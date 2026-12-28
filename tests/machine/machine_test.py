#!/usr/bin/env python3
"""The program on a real Kubernetes machine: a private image whose login lies in the store alone.

Usage (as root, on Linux, x86_64):
    python3 -I -B machine_test.py <program> <pause program> <binaries> <keycloak home> <empty scratch folder, short path>
  <program>        this repository's binary, built with CGO_ENABLED=0 for this machine
  <pause program>  tests/machine/pause, built the same way: the app in every test image
  <binaries>       a folder with etcd, kube-apiserver, kubelet and bao
Needed besides: containerd, ctr, runc, java, openssl and python3 on the PATH; no internet. Run it again at each new Kubernetes
version, with that version's kube-apiserver and kubelet. It takes about fifteen minutes, and ends with 1 if a check fails.

Real here: the program, the kubelet, the API server, containerd, Keycloak, OpenBao. Every credential is drawn when it starts and
every service is its own; it stops them all at the end. Stand-ins: a small registry, no scheduler (the pods name the machine), and
relays in place of the private paths by which a machine reaches the two services, two paths to each.

What it cannot show: ARM64, a sandboxed container runtime, a distribution's own way of starting the kubelet, admission rules,
a proxy that checks requests on the way to the store, two real machines, or how long anything takes on other hardware.

The disk: the kubelet clears images away when the disk passes a limit, 85% full unless set. Kubernetes 1.36.4 then also forgets who
fetched the images in use, and by its default rule lets every app on the machine use them. So the kubelet has AlwaysVerify here, as
README says, and the last part runs with the clearing on, whatever this machine's disk holds. Before that it is off, or every other
check would depend on how full the disk is.
"""
import base64, collections, hashlib, http.client, http.server, io, json, os, secrets, signal, socket, ssl, subprocess, sys, tarfile, threading, time, urllib.parse

PROGRAM, PAUSE, BIN, KC, SCR = [os.path.abspath(a) for a in sys.argv[1:6]]
ETCD, API, KC_HTTP, KC_REAL, KC_MGMT, KC_NAME, BAO, BAO_CLUSTER, REGP, DOCP, KUBELET, M_KC, M_BAO, M_KC2, M_BAO2 = range(42101, 42116)
MACHINE = "127.0.0.3"                              # the address the machine's two private paths have, and that the store sees
APPS = "127.0.0.2"                                 # the apps' own way to the store
CLUSTER, ISS, AUD = "https://kubernetes.default.svc.cluster.local", "https://localhost:%d/realms/" % KC_NAME, "https://store.example.com"
REG, REG2 = "registry.customer.example", "public.registry.example"
MARK = "registry-login.example.com/"
gen = lambda: secrets.token_urlsafe(24)
ADMIN, KADM, NODE_A, NODE_B, USER, LOGIN = gen(), gen(), gen(), gen(), "puller", gen()
ROOT, UNSEAL = "", ""
CLEAN = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "JAVA_HOME") if k in os.environ}
fails, n, procs, DOC = [], 0, {}, {"down": False}


def say(s): print(s, flush=True)


def check(what, ok, got):
    global n
    n += 1
    if not ok: fails.append(n)
    say("%s [%02d] %s -- got: %s" % ("PASS" if ok else "FAIL", n, what, got))


def W(p, t):
    with open(SCR + "/" + p, "w") as f: f.write(t)


def sh(*a): subprocess.run(a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=SCR)


def until(f, secs):
    t = time.time()
    while time.time() - t < secs:
        if f(): return round(time.time() - t, 1)
        time.sleep(.5)
    return None


def start(name, *a, **e):
    log = open("%s/%s.log" % (SCR, name), "a")
    procs[name] = subprocess.Popen(a, env=dict(CLEAN, **e), stdout=log, stderr=log, start_new_session=True, cwd=SCR)


def call(port, method, path, body=None, headers=None, form=False, src="127.0.0.1", tls=None):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=60, source_address=(src, 0), context=tls) if tls else http.client.HTTPConnection("127.0.0.1", port, timeout=60, source_address=(src, 0))
    h = dict(headers or {})
    if body is not None:
        h.setdefault("Content-Type", "application/x-www-form-urlencoded" if form else "application/json")
        body = urllib.parse.urlencode(body) if form else json.dumps(body)
    c.request(method, path, body, h)
    r = c.getresponse(); raw = r.read()
    try: d = json.loads(raw) if raw else {}
    except ValueError: d = {"raw": raw[:300].decode("latin1")}
    return r.status, d, r.getheader("Location")


class Road:
    """A way from one address to a service. open; silent: it takes a connection and says nothing; shut: it drops it."""
    def __init__(self, at, port, to):
        self.mode, self.src, self.to, self.live = "open", at, to, set()
        self.s = socket.create_server((at, port), backlog=64); threading.Thread(target=self.run, daemon=True).start()

    def set(self, mode):
        self.mode = mode                           # and what is connected now is cut, or a kept connection would go on
        for s in list(self.live):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass

    def run(self):
        while True:
            c, _ = self.s.accept()
            if self.mode == "open": threading.Thread(target=self.one, args=(c,), daemon=True).start()
            elif self.mode == "shut": c.close()
            else: threading.Timer(30, c.close).start()

    def one(self, c):
        try: d = socket.create_connection(("127.0.0.1", self.to), 10, (self.src, 0))
        except OSError: c.close(); return
        self.live |= {c, d}
        def pipe(a, b):
            try:
                while True:
                    x = a.recv(65536)
                    if not x: break
                    b.sendall(x)
            except OSError: pass
            for s in (a, b):
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass
        t = threading.Thread(target=pipe, args=(c, d), daemon=True); t.start(); pipe(d, c); t.join(); self.live -= {c, d}; c.close(); d.close()


class Both:
    """The machine's two ways to a service, set as one."""
    def __init__(self, *roads): self.roads = roads
    def set(self, mode):
        for r in self.roads: r.set(mode)


# --- the machine's log: every line the program writes there
LINES = []
def machine_log():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(SCR + "/log.sock")
    while True:
        x = s.recv(4096).decode("latin1"); LINES.append((time.time(), dict(p.split("=", 1) for p in x.split("]: ", 1)[1].split()), x))
said = lambda since=0: [x[1]["outcome"] for x in LINES[since:]]


# --- Keycloak
admin = lambda: call(KC_HTTP, "POST", "/realms/master/protocol/openid-connect/token", {"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": ADMIN}, form=True)[1]["access_token"]


def kc(want, method, path, body=None):
    st, d, loc = call(KC_HTTP, method, "/admin/realms" + path, body, {"Authorization": "Bearer " + admin()}); assert st == want, (method, path, st, d); return d if d else loc


def hard(name, value, typ="String"):
    return {"name": name, "protocol": "openid-connect", "protocolMapper": "oidc-hardcoded-claim-mapper", "config": {"claim.name": name, "claim.value": value, "jsonType.label": typ,
            "access.token.claim": "true", "id.token.claim": "false", "userinfo.token.claim": "false"}}


def app(client, account, login):
    """An app's client: its cluster account is its only credential, and its token names the one login its image is fetched with."""
    maps = [{"name": "aud", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper", "config": {"included.custom.audience": AUD, "access.token.claim": "true", "id.token.claim": "false"}},
            hard("customer", "a"), hard("store_app", client + "." + secrets.token_hex(8)), hard("image_pull", json.dumps({"vault": login[0], "name": login[1]}), "JSON")]
    kc(201, "POST", "/a/clients", {"clientId": client, "enabled": True, "protocol": "openid-connect", "publicClient": False, "serviceAccountsEnabled": True, "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False, "fullScopeAllowed": False, "defaultClientScopes": [], "optionalClientScopes": [], "protocolMappers": maps, "clientAuthenticatorType": "federated-jwt",
        "attributes": {"access.token.lifespan": "300", "jwt.credential.issuer": "cluster", "jwt.credential.sub": "system:serviceaccount:%s:%s" % account}})


def name_login(client, login):
    """What the platform does when an app's login is changed or taken away: another login in its token, and a new identity at the store."""
    i = kc(200, "GET", "/a/clients?clientId=" + client)[0]
    for name, value in (("image_pull", json.dumps({"vault": login[0], "name": login[1]})), ("store_app", client + "." + secrets.token_hex(8))):
        m = [x for x in i["protocolMappers"] if x["name"] == name][0]; m["config"]["claim.value"] = value
        kc(204, "PUT", "/a/clients/%s/protocol-mappers/models/%s" % (i["id"], m["id"]), m)


def trust(realm, first=False, **config):
    c = dict({"issuer": CLUSTER, "issuerDiscoveryUrl": "http://127.0.0.1:%d" % DOCP, "fedClientAssertionMaxExp": "660"}, **config); d = {"alias": "cluster", "providerId": "kubernetes", "enabled": True, "config": c}
    if first: kc(201, "POST", "/%s/identity-provider/instances" % realm, d)
    else: kc(204, "PUT", "/%s/identity-provider/instances/cluster" % realm, dict(kc(200, "GET", "/%s/identity-provider/instances/cluster" % realm), config=c))


def new_key(realm):
    """The realm signs with a new key from now on."""
    kc(201, "POST", "/%s/components" % realm, {"name": "new-" + secrets.token_hex(4), "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider", "config": {"priority": ["1000"], "algorithm": ["RS256"], "enabled": ["true"], "active": ["true"]}})


def trade(t):
    st, d, _ = call(KC_HTTP, "POST", "/realms/a/protocol/openid-connect/token", dict(grant_type="client_credentials", client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion=t), form=True)
    return st, d.get("access_token"), d


# --- the store
def bao(tok, method, path, body=None, ns=None, src="127.0.0.1"):
    h = {k: v for k, v in (("X-Vault-Token", tok), ("X-Vault-Namespace", ns)) if v}
    return call(BAO, method, "/v1/" + path, body, h, src=src, tls=TLS_STORE)[:2]


def root(method, path, body=None, ns=None):
    st, d = bao(ROOT, method, path, body, ns); assert st in (200, 204), (method, path, st, d); return d


def store_customer(ns):
    root("POST", "sys/namespaces/" + ns, {}); root("POST", "sys/mounts/registry-logins", {"type": "kv", "options": {"version": "2"}}, ns); root("POST", "sys/mounts/secrets", {"type": "kv", "options": {"version": "2"}}, ns)
    for m, src in (("image-pull", MACHINE), ("apps", APPS)):
        root("POST", "sys/auth/" + m, {"type": "jwt"}, ns)
        root("POST", "auth/%s/config" % m, {"oidc_discovery_url": ISS + ns, "bound_issuer": ISS + ns, "oidc_discovery_ca_pem": open(SCR + "/ca.pem").read()}, ns)
        acc = root("GET", "sys/auth", None, ns)["data"][m + "/"]["accessor"]; who = "identity.entity.aliases.%s.metadata" % acc
        rule = 'path "registry-logins/data/{{%s.vault}}/{{%s.name}}" { capabilities = ["read"] }\npath "registry-logins/data/-/-" { capabilities = ["deny"] }\n' % (who, who) if m == "image-pull" else 'path "secrets/data/*" { capabilities = ["read"] }\n'
        root("PUT", "sys/policies/acl/" + m, {"policy": rule + 'path "auth/token/revoke-self" { capabilities = ["update"] }'}, ns)
        root("POST", "auth/%s/role/%s" % (m, m), {"role_type": "jwt", "user_claim": "store_app", "bound_audiences": [AUD], "bound_claims_type": "glob", "bound_claims": {"customer": ns, "azp": "app-*"},
            "claim_mappings": {"/image_pull/vault": "vault", "/image_pull/name": "name"}, "token_policies": [m], "token_no_default_policy": True, "token_bound_cidrs": [src + "/32"], "token_ttl": 60, "token_max_ttl": 60}, ns)


def store_login(jwt, door="image-pull", ns="a", src=MACHINE):
    st, d = bao(None, "POST", "auth/%s/login" % door, {"role": door, "jwt": jwt}, ns, src); return st, (d.get("auth") or {}).get("client_token"), d


def document(*hosts): return json.dumps({"auths": {h: {"auth": base64.b64encode((USER + ":" + LOGIN).encode()).decode()} for h in hosts}})


def put_login(path, text, ns="a"): root("POST", "registry-logins/data/" + path, {"data": {"value": text}}, ns)


def store_starts():
    start("bao", BIN + "/bao", "server", "-config=" + SCR + "/bao.json", HOME=SCR)
    up("store", lambda: call(BAO, "GET", "/v1/sys/seal-status", tls=TLS_STORE)[0] == 200)


def unseal(): st, d = bao(None, "PUT", "sys/unseal", {"key": UNSEAL}); assert st == 200 and not d["sealed"], st; up("store in use", lambda: call(BAO, "GET", "/v1/sys/health", tls=TLS_STORE)[0] == 200)


# --- Kubernetes
def k8(method, path, body=None, tok=None): return call(API, method, path, body, {"Authorization": "Bearer " + (tok or KADM)}, tls=TLS)[:2]


def k8s(method, path, body=None):
    st, d = k8(method, path, body); assert st in (200, 201), (method, path, st, d); return d


def claims(t): p = t.split(".")[1]; return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def ask(ns, account, pod, node, realm="a"):
    """A token as the kubelet asks for one: bound to a pod, no life named."""
    st, d = k8("POST", "/api/v1/namespaces/%s/serviceaccounts/%s/token" % (ns, account), {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
        "spec": dict({"audiences": [ISS + realm]}, **({"boundObjectRef": pod} if pod else {}))}, node)
    return st, d["status"]["token"] if st == 201 else d.get("message", "")[:160]


def account(ns, name, mark="a"):
    k8s("POST", "/api/v1/namespaces/%s/serviceaccounts" % ns, {"metadata": {"name": name, "annotations": {MARK + mark: "yes"} if mark else {}}, "automountServiceAccountToken": False})


def pod(ns, name, acc, *images, node="machine-a"):
    d = k8s("POST", "/api/v1/namespaces/%s/pods" % ns, {"metadata": {"name": name}, "spec": {"nodeName": node, "serviceAccountName": acc, "automountServiceAccountToken": False, "hostNetwork": True,
        "tolerations": [{"operator": "Exists"}], "terminationGracePeriodSeconds": 1, "containers": [{"name": "c%d" % i, "image": x, "imagePullPolicy": "IfNotPresent"} for i, x in enumerate(images)]}})
    return dict(kind="Pod", apiVersion="v1", name=name, uid=d["metadata"]["uid"])


def states(ns, name):
    """(state, reason, message, restarts) of each container, in order."""
    out = []
    for s in sorted(k8("GET", "/api/v1/namespaces/%s/pods/%s" % (ns, name))[1].get("status", {}).get("containerStatuses") or [], key=lambda s: s["name"]):
        k = next(iter(s.get("state", {})), "none"); x = s.get("state", {}).get(k, {}); out.append((k, x.get("reason", ""), (x.get("message") or "")[:200], s.get("restartCount")))
    return out or [("none", "", "", 0)]


state = lambda ns, name: states(ns, name)[0]
runs = lambda ns, name: (lambda: all(s[0] == "running" for s in states(ns, name)) and state(ns, name)[0] != "none")
waits_for_image = lambda ns, name: (lambda: state(ns, name)[0] == "waiting" and "mage" in state(ns, name)[1])


def remove(name):
    k8("DELETE", "/api/v1/namespaces/a-dev/pods/" + name, {"gracePeriodSeconds": 0}); assert until(lambda: k8("GET", "/api/v1/namespaces/a-dev/pods/" + name)[0] == 404, 60) is not None, name


def ctr(*a): return subprocess.run(["ctr", "-a", SCR + "/c.sock", "-n", "k8s.io"] + list(a), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=CLEAN).stdout.decode()


def crash(name):
    """The app's own processes end, as after a fault. It returns a test for 'every container is back'."""
    r = [s[3] for s in states("a-dev", name)]; ids = ctr("containers", "ls", "-q", 'labels."io.kubernetes.pod.name"==%s,labels."io.cri-containerd.kind"==container' % name).split(); assert ids, "nothing to end"
    for i in ids: ctr("tasks", "kill", "-s", "SIGKILL", i)
    return lambda: runs("a-dev", name)() and all(s[3] > x for s, x in zip(states("a-dev", name), r))


def watch(name, secs, stop=lambda s: s[0] == "running"):
    t, seen = time.time(), []
    while time.time() - t < secs:
        s = state("a-dev", name)[:2]
        if not seen or seen[-1][1] != s: seen.append((round(time.time() - t), s))
        if stop(s): break
        time.sleep(.5)
    return seen


def kubelet_settings(high=100, rule="AlwaysVerify"):
    """high: how full the disk may be, in percent, before images are cleared away; 100 is never."""
    W("kubelet.json", json.dumps({"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration", "authentication": {"anonymous": {"enabled": False}, "webhook": {"enabled": False}}, "authorization": {"mode": "AlwaysAllow"},
        "failCgroupV1": False, "cgroupsPerQOS": False, "enforceNodeAllocatable": [], "failSwapOn": False, "cgroupDriver": "cgroupfs", "address": "127.0.0.1", "port": KUBELET, "healthzPort": 0,
        "containerRuntimeEndpoint": "unix://%s/c.sock" % SCR, "evictionHard": {"memory.available": "50Mi"}, "syncFrequency": "5s", "resolvConf": "/etc/resolv.conf",
        "imageGCHighThresholdPercent": high, "imageGCLowThresholdPercent": high - 1, "imagePullCredentialsVerificationPolicy": rule}))


def kubelet():
    start("kubelet", BIN + "/kubelet", "--config=kubelet.json", "--kubeconfig=node.json", "--root-dir=" + SCR + "/kubelet", "--hostname-override=machine-a", "--node-ip=127.0.0.1", "--v=2",
          "--image-credential-provider-config=providers.json", "--image-credential-provider-bin-dir=" + SCR + "/plugins", "--cert-dir=" + SCR + "/pki")


def up(what, f):
    for _ in range(400):
        for name, p in procs.items():
            if p.poll() is not None: raise SystemExit("%s ended: see its log" % name)
        try:
            if f(): return
        except (OSError, AssertionError, http.client.HTTPException): pass
        time.sleep(1)
    raise SystemExit("not up: " + what)


# --- a small registry with one login. What lies under open/ needs none.
BLOBS, MANIFESTS, SEEN = {}, {}, []
dig = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()


def image(name):
    b = io.BytesIO(); t = tarfile.open(fileobj=b, mode="w"); i = tarfile.TarInfo("pause"); data = open(PAUSE, "rb").read(); i.size, i.mode = len(data), 0o755
    t.addfile(i, io.BytesIO(data)); t.close(); layer = b.getvalue()
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Entrypoint": ["/pause"], "Labels": {"note": name}}, "rootfs": {"type": "layers", "diff_ids": [dig(layer)]}}).encode()
    man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": dig(cfg), "size": len(cfg)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": dig(layer), "size": len(layer)}]}).encode()
    BLOBS.update({dig(layer): layer, dig(cfg): cfg}); MANIFESTS[name] = MANIFESTS[dig(man)] = man


class Registry(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self):
        a = self.headers.get("Authorization", ""); u = base64.b64decode(a[6:]).decode() if a.startswith("Basic ") else ":"
        ref = self.path.split("/v2/", 1)[-1].split("?")[0]; b, t = b"{}", "application/json"
        if not ref.startswith("open/") and u != USER + ":" + LOGIN: code = 401
        elif "/manifests/" in ref:
            r, tag = ref.split("/manifests/"); b = MANIFESTS.get(tag if tag.startswith("sha256") else r + ":" + tag); code = 200 if b else 404; t = "application/vnd.oci.image.manifest.v1+json"
        elif "/blobs/" in ref: b = BLOBS.get(ref.split("/blobs/")[1]); code = 200 if b else 404; t = "application/octet-stream"
        else: code = 200
        SEEN.append((time.time(), ref, u.split(":")[0], code)); b = b or b""
        self.send_response(code); self.send_header("Content-Type", t); self.send_header("Content-Length", str(len(b)))
        if "manifests" in ref and code == 200: self.send_header("Docker-Content-Digest", dig(b))
        if code == 401: self.send_header("WWW-Authenticate", 'Basic realm="registry"')
        self.end_headers()
        if self.command == "GET": self.wfile.write(b)
    do_GET = do_HEAD = answer
    def log_message(self, *a): pass


def serve(port, h): threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", port), h).serve_forever, daemon=True).start()


def found(*needles): return subprocess.run(["grep", "-rlaF"] + [x for w in needles for x in ("-e", w)] + [SCR], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode().split()


def program(tok, img=REG + "/acme/web"):
    """The program run by hand, as the kubelet runs it: (exit code, the answer or None, its line)."""
    k = len(LINES); r = subprocess.run([SCR + "/plugins/registry-login-a", "--config", SCR + "/a.json"], input=json.dumps({"apiVersion": "credentialprovider.kubelet.k8s.io/v1", "kind": "CredentialProviderRequest",
        "image": img, "serviceAccountToken": tok}).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=CLEAN, cwd=SCR); time.sleep(.1)
    return r.returncode, json.loads(r.stdout) if r.stdout else None, LINES[k][1] if len(LINES) > k else None


def put_program(path):                             # a rename, so that a running copy does not stand in the way
    sh("cp", path, SCR + "/plugins/.new"); os.chmod(SCR + "/plugins/.new", 0o755); os.rename(SCR + "/plugins/.new", SCR + "/plugins/registry-login-a")


def setup():
    global TLS, TLS_STORE, ROOT, UNSEAL, ROADS
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(1))    # so that the services are stopped then too
    for d in ("plugins", "certs.d/" + REG, "certs.d/" + REG2, "certs.d/platform.example", "etcd", "bao"): os.makedirs(SCR + "/" + d, exist_ok=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=throwaway", "-addext", "keyUsage=critical,keyCertSign")
    for name, san in (("tls", "DNS:localhost,IP:127.0.0.1"), ("store", "DNS:store.example.com")):
        W(name + ".ext", "authorityKeyIdentifier=keyid\nsubjectAltName=" + san); sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + name)
        sh("openssl", "x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", name + ".ext", "-out", name + ".crt")
    sh("openssl", "genrsa", "-out", "sa.key", "2048")
    TLS = ssl.create_default_context(cafile=SCR + "/ca.pem"); TLS_STORE = ssl.create_default_context(cafile=SCR + "/ca.pem"); TLS_STORE.check_hostname = False   # this script's own calls only
    threading.Thread(target=machine_log, daemon=True).start()
    ROADS = {"store 1": Road(MACHINE, M_BAO, BAO), "store 2": Road(MACHINE, M_BAO2, BAO), "keycloak 1": Road(MACHINE, M_KC, KC_REAL), "keycloak 2": Road(MACHINE, M_KC2, KC_REAL), "keycloak, from the store": Road("127.0.0.1", KC_NAME, KC_REAL)}
    ROADS.update({s: Both(ROADS[s + " 1"], ROADS[s + " 2"]) for s in ("store", "keycloak")})
    put_program(PROGRAM); sh("cp", PROGRAM, SCR + "/plugins/registry-login-b")
    for c in ("a", "b"):
        W(c + ".json", json.dumps({"identity": {"connect_to": ["%s:%d" % (MACHINE, p) for p in (M_KC, M_KC2)], "token_endpoint": ISS + c + "/protocol/openid-connect/token"},
            "store": {"connect_to": ["%s:%d" % (MACHINE, p) for p in (M_BAO, M_BAO2)], "url": "https://store.example.com", "namespace": c, "sign_in_mount": "image-pull", "sign_in_role": "image-pull", "logins_mount": "registry-logins", "logins_field": "value"},
            "ca_file": SCR + "/ca.pem", "log_socket": SCR + "/log.sock"}))
    W("providers.json", json.dumps({"apiVersion": "kubelet.config.k8s.io/v1", "kind": "CredentialProviderConfig", "providers": [{"name": "registry-login-" + c, "apiVersion": "credentialprovider.kubelet.k8s.io/v1",
        "defaultCacheDuration": "0s", "matchImages": ["*.*", "*.*.*", "*.*.*.*", "*.*.*.*.*"], "args": ["--config", SCR + "/" + c + ".json"],
        "tokenAttributes": {"serviceAccountTokenAudience": ISS + c, "cacheType": "ServiceAccount", "requireServiceAccount": True, "requiredServiceAccountAnnotationKeys": [MARK + c]}} for c in ("a", "b")]}))
    for r in (REG, REG2, "platform.example"): W("certs.d/%s/hosts.toml" % r, 'server = "http://127.0.0.1:%d"\n[host."http://127.0.0.1:%d"]\n  capabilities = ["pull", "resolve"]\n' % (REGP, REGP))
    W("users.csv", '%s,run,run,"system:masters"\n%s,system:node:machine-a,a,"system:nodes"\n%s,system:node:machine-b,b,"system:nodes"\n' % (KADM, NODE_A, NODE_B))
    kubelet_settings()
    W("node.json", json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "x", "contexts": [{"name": "x", "context": {"cluster": "x", "user": "x"}}],
        "clusters": [{"name": "x", "cluster": {"server": "https://127.0.0.1:%d" % API, "certificate-authority": SCR + "/ca.pem"}}], "users": [{"name": "x", "user": {"token": NODE_A}}]}))
    W("containerd.toml", '''version = 3
root = "%s/containerd"
state = "%s/state"
[grpc]
  address = "%s/c.sock"
[ttrpc]
  address = "%s/t.sock"
[plugins."io.containerd.cri.v1.images"]
  [plugins."io.containerd.cri.v1.images".pinned_images]
    sandbox = "platform.example/open/pause:1"
  [plugins."io.containerd.cri.v1.images".registry]
    config_path = "%s/certs.d"
[plugins."io.containerd.cri.v1.runtime"]
  restrict_oom_score_adj = true
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runc]
  runtime_type = "io.containerd.runc.v2"
''' % ((SCR,) * 5))
    W("bao.json", json.dumps({"storage": {"raft": {"path": SCR + "/bao", "node_id": "one"}}, "api_addr": "https://127.0.0.1:%d" % BAO, "cluster_addr": "https://127.0.0.1:%d" % BAO_CLUSTER, "listener": {"tcp": {"address": "127.0.0.1:%d" % BAO, "cluster_address": "127.0.0.1:%d" % BAO_CLUSTER, "tls_cert_file": SCR + "/store.crt", "tls_key_file": SCR + "/store.key"}}}))
    for x in ("open/pause:1", "open/plain:1", "open/both:1", "acme/web:1", "acme/late:1", "acme/wrong:1", "acme/both:1", "acme/aged:1", "acme/way1:1", "acme/way2:1", "acme/way3:1"): image(x)
    serve(REGP, Registry)
    start("etcd", BIN + "/etcd", "--data-dir", SCR + "/etcd", "--listen-client-urls", "http://127.0.0.1:%d" % ETCD, "--advertise-client-urls", "http://127.0.0.1:%d" % ETCD, "--listen-peer-urls", "http://127.0.0.1:0")
    start("kube", BIN + "/kube-apiserver", "--etcd-servers=http://127.0.0.1:%d" % ETCD, "--bind-address=127.0.0.1", "--secure-port=%d" % API, "--tls-cert-file=tls.crt", "--tls-private-key-file=tls.key", "--token-auth-file=users.csv",
          "--authorization-mode=Node,RBAC", "--enable-admission-plugins=NodeRestriction", "--service-cluster-ip-range=10.250.0.0/24", "--service-account-issuer=" + CLUSTER, "--service-account-signing-key-file=sa.key", "--service-account-key-file=sa.key")
    start("kc", KC + "/bin/kc.sh", "start-dev", "--db=dev-mem", "--http-host=127.0.0.1", "--http-port=%d" % KC_HTTP, "--https-port=%d" % KC_REAL, "--http-management-port=%d" % KC_MGMT, "--http-management-scheme=http", "--hostname=https://localhost:%d" % KC_NAME,
          "--https-certificate-file=%s/tls.crt" % SCR, "--https-certificate-key-file=%s/tls.key" % SCR, KC_BOOTSTRAP_ADMIN_USERNAME="admin", KC_BOOTSTRAP_ADMIN_PASSWORD=ADMIN)
    store_starts(); d = bao(None, "PUT", "sys/init", {"secret_shares": 1, "secret_threshold": 1})[1]; ROOT, UNSEAL = d["root_token"], d["keys_base64"][0]; unseal()
    up("cluster", lambda: k8s("GET", "/api/v1/namespaces/default")); up("keycloak", lambda: call(KC_HTTP, "GET", "/realms/master")[0] == 200)

    keys = json.dumps(k8s("GET", "/openid/v1/jwks")).encode()
    disc = json.dumps({"issuer": CLUSTER, "jwks_uri": "http://127.0.0.1:%d/jwks" % DOCP, "response_types_supported": ["id_token"], "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"]}).encode()
    class Doc(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if DOC["down"]: self.send_error(503); return
            b = keys if self.path == "/jwks" else disc
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def log_message(self, *a): pass
    serve(DOCP, Doc)
    kc(201, "POST", "", {"realm": "a", "enabled": True}); kc(201, "POST", "", {"realm": "b", "enabled": True}); F = "clients-with-cluster"
    kc(201, "POST", "/a/authentication/flows/clients/copy", {"newName": F})
    fed = lambda: [x for x in kc(200, "GET", "/a/authentication/flows/%s/executions" % F) if x.get("providerId") == "federated-jwt"]
    if not fed(): kc(201, "POST", "/a/authentication/flows/%s/executions/execution" % F, {"provider": "federated-jwt"})
    call(KC_HTTP, "PUT", "/admin/realms/a/authentication/flows/%s/executions" % F, dict(fed()[0], requirement="ALTERNATIVE"), {"Authorization": "Bearer " + admin()}); kc(204, "PUT", "/a", {"clientAuthenticationFlow": F})
    trust("a", first=True)
    store_customer("a"); store_customer("b")
    put_login("dev/acme", document(REG)); put_login("dev/elsewhere", document("another.example")); put_login("test/acme", document(REG)); put_login("dev/acme", document(REG), "b"); root("POST", "secrets/data/dev/db", {"data": {"value": gen()}}, "a")

    for ns in ("a-dev", "b-dev"): k8s("POST", "/api/v1/namespaces", {"metadata": {"name": ns}})
    k8s("POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", {"metadata": {"name": "ask-a"}, "rules": [{"apiGroups": [""], "resources": [ISS + "a"], "verbs": ["request-serviceaccounts-token-audience"]}]})
    k8s("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/a-dev/rolebindings", {"metadata": {"name": "ask-a"}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "ask-a"},
        "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "system:node:machine-a"}]})
    for a, l in (("web", ("dev", "acme")), ("wrong", ("dev", "elsewhere")), ("norights", ("-", "-")), ("gone", ("dev", "acme")), ("two", ("dev", "acme")), ("aged", ("dev", "acme"))): account("a-dev", a); app("app-" + a, ("a-dev", a), l)
    account("a-dev", "plain", None); account("b-dev", "web", None)
    start("containerd", "containerd", "--config", SCR + "/containerd.toml"); up("containerd", lambda: os.path.exists(SCR + "/c.sock")); kubelet(); up("machine", lambda: k8("GET", "/api/v1/nodes/machine-a")[0] == 200)
    say("%s; %s; OpenBao %s, %s, Kubernetes %s, kubelet %s" % (subprocess.run([PROGRAM, "--version"], stdout=subprocess.PIPE).stdout.decode().strip(), subprocess.run(["containerd", "--version"], stdout=subprocess.PIPE).stdout.decode().strip(),
        bao(None, "GET", "sys/health")[1]["version"], os.path.basename(KC), k8s("GET", "/version")["gitVersion"], k8s("GET", "/api/v1/nodes/machine-a")["status"]["nodeInfo"]["kubeletVersion"]))


def pull():
    say("\n== One download")
    since = len(LINES); P = pod("a-dev", "web", "web", REG + "/acme/web:1"); t = until(runs("a-dev", "web"), 180); c = claims(ask("a-dev", "web", P, NODE_A)[1]); l = LINES[-1][1] if LINES else {}
    check("the kubelet's own one-hour token is taken, the image is fetched with the login, the app runs, and the store sign-in is ended",
          c["exp"] - c["iat"] == 3600 and t is not None and said(since) == ["served"] and l["sign_in_ended"] == "true" and any(s[1].startswith("acme/web/blobs") and s[2] == USER and s[3] == 200 for s in SEEN), (c["exp"] - c["iat"], t, l))
    b64 = lambda s: base64.b64encode(s.encode()).decode(); global SECRET; SECRET = (LOGIN, b64(LOGIN), b64(USER + ":" + LOGIN))
    hit, control = found(*SECRET), found("acme/web")
    check("the login is in no file of the kubelet, containerd, the cluster's database, the store or any log; CONTROL the image's name is in several", not hit and len(control) > 2, (hit, len(control)))
    rec = subprocess.run("cat %s/kubelet/image_manager/pulled/*" % SCR, shell=True, stdout=subprocess.PIPE).stdout.decode()
    check("the kubelet's own record of the download names the account", '"name":"web"' in rec and "kubernetesServiceAccounts" in rec, rec[-160:])
    since = len(LINES); pod("a-dev", "plain", "plain", REG2 + "/open/plain:1"); t = until(runs("a-dev", "plain"), 90)
    check("an app whose account has no mark: the program is not started, a public image runs", t is not None and len(LINES) == since, (t, said(since)))
    since = len(LINES); pod("a-dev", "wrong", "wrong", REG + "/acme/wrong:1"); until(waits_for_image("a-dev", "wrong"), 90)
    check("an app whose login is for another registry: nothing is handed over", "login_for_another_registry" in said(since) and "served" not in said(since) and state("a-dev", "wrong")[0] == "waiting", (said(since), state("a-dev", "wrong")[:3]))
    log = open(SCR + "/kubelet.log").read()
    check("the other customer's entry on the same machine was never started; and the kubelet's log has the program's reason for the failure", "registry-login-b" not in log.split("Failed to provide credentials", 1)[-1] and "outcome=login_for_another_registry" in log, len(log))
    return P


def machine_rights(P):
    say("\n== What the machine's own identity can ask for")
    PB, PO = pod("a-dev", "on-b", "norights", REG + "/acme/web:1", node="machine-b"), pod("b-dev", "web", "web", REG2 + "/open/plain:1")
    for what, want, got in (("an app of its own", 201, ask("a-dev", "web", P, NODE_A)), ("an app on another machine", 403, ask("a-dev", "norights", PB, NODE_A)), ("the other machine, for this one's app", 403, ask("a-dev", "web", P, NODE_B)),
                            ("no app named", 403, ask("a-dev", "web", None, NODE_A)), ("another customer's app here, for this customer's realm", 403, ask("b-dev", "web", PO, NODE_A)), ("a realm it was not given", 403, ask("a-dev", "web", P, NODE_A, "b"))):
        check("a token for %s: %s" % (what, want), got[0] == want, got[0] if want == 201 else got)


def door(P):
    say("\n== What that token opens at the store")
    jwt = trade(ask("a-dev", "web", P, NODE_A)[1])[1]; st, s, _ = store_login(jwt); g = lambda path, m="GET", b=None, ns="a", src=MACHINE: bao(s, m, path, b, ns, src)[0]
    check("its one login", st == 200 and g("registry-logins/data/dev/acme") == 200, st)
    got = [g("registry-logins/data/dev/elsewhere"), g("registry-logins/data/test/acme"), g("secrets/data/dev/db"), g("registry-logins/metadata/dev", "LIST"), g("registry-logins/data/dev/acme", "POST", {"data": {"value": "x"}}), g("registry-logins/data/dev/acme", "DELETE")]
    check("not another login, the same name in another place, an ordinary secret, a list, a write, a delete", got == [403] * 6, got)
    got = [g("registry-logins/data/dev/acme", ns="b"), store_login(jwt, ns="b")[0], bao(ROOT, "GET", "registry-logins/data/dev/acme", None, "b")[0]]
    check("not another customer's login of the same name, nor that customer's door; CONTROL it is there", got == [403, 400, 200], got)
    got = [store_login(jwt, src=APPS)[0], store_login(jwt, "apps")[0], g("registry-logins/data/dev/acme", src=APPS)]
    check("this door from the apps' road, the apps' door from the machine, the sign-in carried to another address: refused", got == [403] * 3, got)


def two_registries():
    say("\n== An app with two containers, their images from two registries, one of them public")
    since, seen = len(LINES), len(SEEN); pod("a-dev", "two", "two", REG + "/acme/both:1", REG2 + "/open/both:1"); t = until(runs("a-dev", "two"), 120)
    check("it starts: one login served, nothing handed over for the public registry", t is not None and sorted(set(said(since))) == ["login_for_another_registry", "served"] and all(s[2] == "" for s in SEEN[seen:] if s[1].startswith("open/")), (t, said(since)))
    t = until(crash("two"), 120); check("both crash, the services up: both are back", t is not None, "%s s" % t)
    ROADS["store"].set("silent"); since = len(LINES); t = until(crash("two"), 200); check("both crash, the store silent: both are back", t is not None and "store_unreachable" in said(since), ("%s s" % t, sorted(set(said(since)))))
    since = len(LINES); pod("a-dev", "two2", "two", REG + "/acme/both:1", REG2 + "/open/both:1"); t = until(runs("a-dev", "two2"), 120)
    check("a second instance starts too, the store silent", t is not None and set(said(since)) <= {"store_unreachable"}, (t, said(since), states("a-dev", "two2")))
    ROADS["store"].set("open")
    # The other order: the public image is first fetched while the store is silent, under an entry without a login.
    account("a-dev", "two-late"); app("app-two-late", ("a-dev", "two-late"), ("dev", "acme")); image("open/second:1"); ROADS["store"].set("silent")
    pod("a-dev", "late2", "two-late", REG2 + "/open/second:1"); t = until(runs("a-dev", "late2"), 120); ROADS["store"].set("open"); t2 = until(crash("late2"), 120)
    check("a public image first fetched while the store is silent runs, and is back after a crash with the services up", t is not None and t2 is not None, (t, t2))


def one_way_down():
    say("\n== One of the two ways to each service is down: an app whose image was never on the machine")
    for i, (mode, down, moved) in enumerate((("shut", "1", "2"), ("silent", "1", "2"), ("shut", "2", None)), 1):
        for s in ("store ", "keycloak "): ROADS[s + down].set(mode)
        since = len(LINES); pod("a-dev", "way%d" % i, "web", REG + "/acme/way%d:1" % i); t = until(runs("a-dev", "way%d" % i), 120); l = [x[1] for x in LINES[since:] if x[1]["outcome"] == "served"]   # an app that waits asks again in between
        for s in ("store ", "keycloak "): ROADS[s + down].set("open")
        check("way %s %s: it starts, with its login" % (down, mode), t is not None and [x.get("moved") for x in l] == [moved], (t, l, said(since)))


def outage():
    say("\n== The store stops answering. Each case is a fresh app, since Kubernetes pauses after a crash")
    IMG = REG + "/acme/web:1"; ROADS["store"].set("silent")
    W("fail.sh", "#!/bin/sh\nexit 1\n"); put_program(SCR + "/fail.sh"); pod("a-dev", "fails", "web", IMG); w = watch("fails", 45)
    check("CONTROL a program that just fails keeps an app down whose image is on the machine", w[-1][1][0] == "waiting" and any("mage" in x[1][1] for x in w), w)
    put_program(PROGRAM); since = len(LINES); pod("a-dev", "starts", "web", IMG); t = until(runs("a-dev", "starts"), 90)
    check("this one lets it start", t is not None and said(since)[:1] == ["store_unreachable"], (t, said(since)))
    t = until(crash("starts"), 120); check("and start again after a crash", t is not None, "%s s" % t)
    os.killpg(procs["kubelet"].pid, signal.SIGTERM); procs["kubelet"].wait(60); back = crash("starts"); kubelet(); t = until(back, 200); check("and with the machine's kubelet started anew", t is not None, "%s s" % t)
    since = len(LINES); pod("a-dev", "nr", "norights", IMG); pod("a-dev", "late", "web", REG + "/acme/late:1"); until(lambda: waits_for_image("a-dev", "nr")() and waits_for_image("a-dev", "late")(), 120); got = state("a-dev", "nr")[:2], state("a-dev", "late")[:2]
    check("an app without a right to the image that lies there waits; so does an image not yet fetched", got[0][0] == got[1][0] == "waiting", (got, said(since)))
    ROADS["store"].set("open"); t = until(runs("a-dev", "late"), 400); check("the store answers again: the waiting app starts by itself", t is not None, "%s s after" % t)
    until(lambda: "no_login_named" in said(since), 400); check("the app without a right still does not", state("a-dev", "nr")[0] == "waiting" and "no_login_named" in said(since), (state("a-dev", "nr")[:2], sorted(set(said(since)))))
    for x in ("nr", "wrong", "fails"): remove(x)          # they would go on asking, and their lines be taken for another app's
    ROADS["keycloak"].set("silent"); since = len(LINES); pod("a-dev", "nokc", "web", IMG); t = until(runs("a-dev", "nokc"), 90); ROADS["keycloak"].set("open")
    check("Keycloak silent, the store up: an app whose image is there starts", t is not None and said(since) == ["identity_unreachable"], (t, LINES[-1][1]))


def taken_away():
    say("\n== The right is taken away while the image lies on the machine")
    IMG = REG + "/acme/web:1"; pod("a-dev", "gone", "gone", IMG); assert until(runs("a-dev", "gone"), 120) is not None
    name_login("app-gone", ("-", "-")); since = len(LINES); pod("a-dev", "gone2", "gone", IMG); w = watch("gone2", 40)
    check("all services up: the app does not start", w[-1][1][0] == "waiting" and any("mage" in x[1][1] for x in w) and set(said(since)) == {"no_login_named"}, (w, said(since)))
    remove("gone2"); ROADS["store"].set("silent"); since = len(LINES); pod("a-dev", "gone3", "gone", IMG); t = until(runs("a-dev", "gone3"), 60); ROADS["store"].set("open")
    say("RECORDED the right taken away AND the store silent: %s, %s (the accepted gap)" % ("it starts" if t is not None else "it does not start", said(since)))


def awkward(P):
    """What the real services say in the cases that are hard to tell apart, and what the program makes of it."""
    say("\n== The two services' awkward answers, the program run by hand")
    t = ask("a-dev", "web", P, NODE_A)[1]; code, a, l = program(t); check("CONTROL the login", code == 0 and a["auth"][REG]["password"] == LOGIN and l["outcome"] == "served", l)
    empty = lambda r, want: r[0] == 0 and r[1]["auth"] == {REG: {"username": "", "password": ""}} and r[2]["outcome"] == want
    failed = lambda r, want: r[0] == 1 and r[1] is None and r[2]["outcome"] == want
    root("PUT", "sys/seal"); r = program(t); check("a sealed store: down", empty(r, "store_error"), r[2])
    os.killpg(procs["bao"].pid, signal.SIGTERM); procs["bao"].wait(60); r = program(t); check("no store: down", empty(r, "store_unreachable"), r[2])
    store_starts(); unseal(); up("store leads", lambda: bao(ROOT, "GET", "sys/mounts")[0] == 200)
    for mode in ("shut", "silent"):
        ROADS["keycloak, from the store"].set(mode); r = program(t); check("a store just started that cannot reach Keycloak (its road %s), while the machine can: down, not refused" % mode, r[0] == 0 and r[2]["outcome"] in ("store_cannot_check", "store_unreachable", "store_error"), r[2])
    ROADS["keycloak, from the store"].set("open"); up("the store's next try", lambda: (program(t)[2] or {}).get("outcome") == "served"); r = program(t); check("and with its road open again: the login", r[0] == 0 and r[2]["outcome"] == "served", r[2])
    root("POST", "registry-logins/data/dev/none", {"data": {"value": "x"}}, "a"); root("DELETE", "registry-logins/data/dev/none", None, "a")
    for path, want in (("dev/none", "login_not_there"), ("dev/never", "login_not_there"), ("dev/broken", "login_unusable")):
        if want == "login_unusable": put_login(path, "puller:x")
        name_login("app-web", path.split("/")); r = program(t); check("a login that is named and is %s: refused" % {"dev/none": "deleted", "dev/never": "not there", "dev/broken": "no login document"}[path], failed(r, want), r[2])
    name_login("app-web", ("dev", "acme")); r = program(t[:-12] + "A" * 12); check("a cluster token that was changed: refused", failed(r, "identity_refused"), r[2])
    kc(204, "PUT", "/a", {"enabled": False}); r = program(t); kc(204, "PUT", "/a", {"enabled": True}); check("the customer switched off at Keycloak: refused", failed(r, "identity_refused"), r[2])
    kid = lambda: json.loads(base64.urlsafe_b64decode(trade(t)[1].split(".")[0] + "=="))["kid"]; old = kid(); new_key("a"); until(lambda: kid() != old, 60); assert kid() != old, "Keycloak still signs with the old key"
    ROADS["keycloak, from the store"].set("shut"); r = program(t); check("Keycloak signs with a new key that the store cannot fetch: down", empty(r, "store_cannot_check"), r[2])
    ROADS["keycloak, from the store"].set("open"); r = program(t); check("and once it can: the login", r[0] == 0 and r[2]["outcome"] == "served", r[2])
    trust("a"); DOC["down"] = True; r = program(t); DOC["down"] = False; say("RECORDED Keycloak cannot reach the cluster's keys: %s %s. Its answer is the one a changed token gets" % (r[0], r[2]))


def old_token():
    """The kubelet keeps an app's cluster token for about 48 minutes of its hour. Keycloak refuses one by its age, when its trust has a limit.
    The limit is lowered to 60 seconds here, so that the test need not wait."""
    say("\n== The kubelet hands over a token it has kept")
    trust("a", fedClientAssertionMaxExp="60"); pod("a-dev", "aged", "aged", REG + "/acme/aged:1"); assert until(runs("a-dev", "aged"), 120) is not None; time.sleep(75)
    since = len(LINES); crash("aged"); w = watch("aged", 60, stop=lambda s: False); l = [x[1] for x in LINES[since:]]
    say("RECORDED all services up, the token older than Keycloak's limit, the app's image on the machine, the app crashes: %s; %s" % (w[-1][1], l[:2]))
    check("the program says why: a refusal, and the token's age", l and l[0]["outcome"] == "identity_refused" and int(l[0]["token_age_s"]) >= 70, l[:1])
    trust("a", fedClientAssertionMaxExp="3600"); t = until(runs("a-dev", "aged"), 400); check("with the limit at an hour, the token's own life, the app is back by itself", t is not None, "%s s" % t); trust("a")


def disk_over_its_limit():
    """The kubelet clears images away, as it does by default on a disk that is 85% full: the limit is 1% here, which any disk is over."""
    say("\n== The disk is over the kubelet's limit for clearing images away")
    IMG = REG + "/acme/web:1"; pulled = SCR + "/kubelet/image_manager/pulled/"
    file = "sha256-" + hashlib.sha256(json.loads(MANIFESTS["acme/web:1"])["config"]["digest"].encode()).hexdigest()    # the kubelet's record of this one image
    known = lambda: file in os.listdir(pulled)         # a folder that cannot be read ends the test: that is not "no record"
    def anew(**settings):                              # it clears at its start, or five minutes later if it does not know the disk yet
        os.killpg(procs["kubelet"].pid, signal.SIGTERM); procs["kubelet"].wait(60); kubelet_settings(**settings); kubelet(); return until(lambda: not known(), 400)
    had = REG + "/acme/web" in json.load(open(pulled + file))["credentialMapping"]; t = anew(high=1)
    check("the kubelet has forgotten who fetched an image that an app is using", had and t is not None and state("a-dev", "web")[0] == "running", (had, t, state("a-dev", "web")[:2]))
    for name, acc, what in (("full-nr", "norights", "an app without a right to it"), ("full-gone", "gone", "an app whose right was taken away")):
        since = len(LINES); pod("a-dev", name, acc, IMG); w = watch(name, 40)
        check("%s does not start" % what, w[-1][1][0] == "waiting" and any("mage" in x[1][1] for x in w) and "no_login_named" in said(since), (w, sorted(set(said(since))))); remove(name)
    ROADS["store"].set("silent"); pod("a-dev", "full-web", "web", IMG); w = watch("full-web", 40); ROADS["store"].set("open"); t = until(runs("a-dev", "full-web"), 400)
    say("RECORDED an app with the right, the store silent: %s (the price of AlwaysVerify)" % (w[-1][1],)); check("an app with the right starts by itself once the store answers", t is not None, t)
    t = anew(high=1, rule="NeverVerifyPreloadedImages"); pod("a-dev", "full-default", "norights", IMG); w = watch("full-default", 40)
    say("RECORDED Kubernetes' default rule instead, the image forgotten after %s s: an app without a right to it is %s" % (t, w[-1][1]))


def CHECKS():
    P = pull(); machine_rights(P); door(P); two_registries(); one_way_down(); outage(); taken_away(); awkward(P); old_token(); disk_over_its_limit()
    hit = found(*SECRET); check("after all of it the login is still in no file", not hit, hit)
    left = [f for f in os.listdir(SCR + "/plugins")]; check("the program left no file beside itself", sorted(left) == ["registry-login-a", "registry-login-b"], left)
    say("RECORDED how the program's runs ended: %s" % dict(collections.Counter(said())))


def stop_all():
    for name in reversed(list(procs)):
        if name == "containerd":
            for t in ctr("tasks", "ls", "-q").split(): ctr("tasks", "kill", "-s", "SIGKILL", t)
            time.sleep(3)
        for sg in (signal.SIGCONT, signal.SIGTERM):
            try: os.killpg(procs[name].pid, sg)
            except ProcessLookupError: pass
        try: procs[name].wait(60)
        except subprocess.TimeoutExpired: os.killpg(procs[name].pid, signal.SIGKILL)


if __name__ == "__main__":
    try: setup(); CHECKS()
    finally: stop_all()
    say("\n%d checks, failed: %s" % (n, fails or "none")); sys.exit(1 if fails else 0)
