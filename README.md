# Kubelet Credential Provider Vault

A [Kubernetes kubelet image credential provider](https://kubernetes.io/docs/tasks/administer-cluster/kubelet-credential-provider/)
that fetches a private image's registry login from [OpenBao](https://openbao.org) or HashiCorp Vault at the moment of the
download. No copy of the login is in the cluster or on the machine.

This is a fork of
[simonostendorf/kubelet-credential-provider-vault](https://github.com/simonostendorf/kubelet-credential-provider-vault).
[FORK.md](FORK.md) says what it changed, and which commit of the original it was last compared with.

## One download

1. The kubelet starts the program with the image's name and a token of the app's service account, on standard input.
2. The program trades that token at an OAuth 2.0 token endpoint (the client credentials grant with the token as the client's
   assertion, RFC 7523; Keycloak takes Kubernetes tokens so) for a token of **the app's own sign-in**.
3. It signs in at the store with it, on a JWT mount. The store's answer names one login: the sign-in's metadata `vault` and
   `name`, which the mount's role takes from the token's claims.
4. It reads that one login, `<logins mount>/data/<vault>/<name>`.
5. It hands the kubelet the entry for this image's registry, to be used once. Nothing else in the login document is handed over.
6. It ends the sign-in, whether or not the read worked, and writes its line to the log. Neither can undo the answer.

What an app may read is for the store's policy to say, not for the program: give the role one templated path.

## When a service is down

The kubelet runs the program before every start of a container, not only before a download. It lets an account use an image
that the account fetched before only if the program answers. So the program tells two cases apart:

- **Nobody refused** (every address of the service gave no answer in time, a certificate that does not check, a sealed or broken
  store, or an answer that cannot be read): it answers with an entry **without a login**. An app whose image is on the machine
  starts; any other waits, and the kubelet tries again.
- **Somebody refused** (the token endpoint or the store said no, no login is named, it is not there, or it is for another
  registry): it fails. An app whose right was taken away does not start, even if the image is on the machine.

**The program's own lost time is never "nobody refused".** When it began too late, was stopped by a signal, or was held up for more
than a second between or beyond its calls, it fails (`request_refused`, `out_of_time`), and the kubelet tries again.

Whoever can take away a right and silence the store at once is not stopped from starting an image that is already there.

## More than one address

Each service may have up to three addresses. **All must lead to the same service**, under one name and one certificate authority:
they are ways to it, such as two proxies, and not services of their own. A list is needed for a single address too; an address
outside a list is refused.

- The first is always tried first. The next is tried after anything that says "nobody refused", as above.
- **A refusal is final.** It is never asked again at another address, and an address that was down before does not soften it.
- After the sign-in, the store is asked first where it answered.

An address that is switched off costs 2 seconds, and a call to one address has 4. Several silent ones can use up the time before
the last is asked. That is "nobody refused" too: the services were silent, and an app must not stay down for it.

## Time

**The program ends within 30 seconds of its start**, half of what the kubelet waits. The kubelet reads the answer when the program
has ended. Counted from the start:

| Second | What |
|---|---|
| 5 | the settings and the request are there and the first call begins, or the run fails and nobody is asked |
| 18 | the three calls that decide are cut off, as "nobody refused". They have 13 seconds at least: three calls of 4, and one to spare |
| 20 | the kubelet has taken the whole answer, or the run fails |
| 25 | ending the sign-in is cut off; it has 4 seconds at most |
| 27 | the log has taken the line, or does not get it; it has 1 second at most |
| 28 | the program ends whatever it still waits for (a file, or a reader of its standard error) |
| 30 | it is gone. The 2 seconds are for the system, to start it and to clear it away |

**It exits with 0 when the kubelet has the whole answer, and only then**, whatever comes after: the kubelet drops the answer of a program
that failed. That is decided once, when the whole answer is out: in time, or the run fails. An entry without a login must be out within a
second beside the time that the services took, and before any signal to stop. All limits are in [internal/budget](internal/budget/budget.go).

On a machine too busy to run the program at all, no program can promise that.

## The log

One line for each run, to the machine's own log (journald or syslog, through the socket in the settings):

    outcome=served sign_in_ended=true ms=212
    outcome=store_refused step=read status=403 sign_in_ended=true ms=180

`outcome` is one of a fixed list ([internal/outcome](internal/outcome/outcome.go)). The line holds fixed words and numbers and
nothing else: no name, no address, no text from an answer. What Go's own libraries would log is dropped. When a run fails, the same line is on standard error, which the
kubelet writes into its own log. `moved` is there when an address was down, and says how many times the program went on to the
next one. `token_age_s` is there when the token endpoint refused: the kubelet keeps a service
account's token for up to 80% of its hour, and an endpoint that limits a token's age refuses an older one. Set that limit to
no less than an hour, or an app that crashes in between waits for the kubelet's next token.

## Settings

One JSON file, [settings.json.example](settings.json.example), named by its absolute path. Every setting is needed, and an
unknown one is refused. **Nothing else changes what the program does:** no other flag, no environment variable, no proxy
setting, no file in the current folder.

| Setting | What it is |
|---|---|
| `identity.connect_to` | the token endpoint's addresses with their ports, one to three in a list, in the order to try them. IP addresses: no name is looked up |
| `identity.token_endpoint` | its URL. The certificate must be for this host, whichever address shows it |
| `store.connect_to` | the store's addresses, the same way |
| `store.url` | `https://` and the store's name, which the certificate must be for |
| `store.namespace` | the namespace sent with every request |
| `store.sign_in_mount`, `store.sign_in_role` | the JWT mount and the role to sign in with |
| `store.logins_mount`, `store.logins_field` | the key-value mount, version 2, and the field that holds the login |
| `ca_file` | the certificate authorities to trust, for both services, and no others |
| `log_socket` | the machine's log, usually `/dev/log` |

The file holds no secret. It decides where tokens are sent, so only root may write to it.

A login is a Docker login document (`{"auths": {"registry.example.com": {"auth": "..."}}}`), with `auth`, or `username` and
`password`. `https://index.docker.io/v1/` stands for Docker Hub. An entry may go on with a path. A pattern (`*.example.com`)
matches nothing.

## With the kubelet

Kubernetes 1.34 or later, where service account tokens for credential providers are on by default.

```yaml
apiVersion: kubelet.config.k8s.io/v1
kind: CredentialProviderConfig
providers:
  - name: kubelet-credential-provider-vault # the file's name in --image-credential-provider-bin-dir
    apiVersion: credentialprovider.kubelet.k8s.io/v1
    matchImages: ["*.*", "*.*.*", "*.*.*.*"]
    defaultCacheDuration: 0s
    args: ["--config", "/etc/registry-login/settings.json"]
    tokenAttributes:
      serviceAccountTokenAudience: https://sign-in.example.com/realms/example
      cacheType: ServiceAccount
      requireServiceAccount: true
      requiredServiceAccountAnnotationKeys: ["registry-login.example.com/fetch"]
```

**If apps on one machine must not use each other's private images,** set the kubelet's `imagePullCredentialsVerificationPolicy` to
`AlwaysVerify`. By default the kubelet lets every app use an image of which it has no record that it fetched it. Kubernetes 1.36.4
drops that record for the images in use whenever the machine's disk passes the limit for clearing images away (85% full unless set).
The price of `AlwaysVerify`: after such a clearing, an app does not start again while a service is down, until the record is there anew.

## Tests

- `make test`: the program as a process, against services made for the test, for every answer they can give.
- [tests/machine](tests/machine/machine_test.py): the program with a real kubelet, containerd, Keycloak and OpenBao. It says at
  its top what it needs and what it cannot show. Run it at each new Kubernetes version.

## Releases

A release holds the program for linux/amd64 and linux/arm64, static, and `SHA256SUMS`. A tag `vX.Y.Z` on `main` makes a **draft**;
a person publishes it.

1. Set `version` in [cmd/root.go](cmd/root.go), merge, and tag that commit: `git tag -a vX.Y.Z -m vX.Y.Z`.
2. Do what the draft's text says: compare the tag's commit, build the files again with `scripts/release-check.sh` (the same
   commit gives the same bytes on any machine), and check GitHub's build record.
3. Publish.

## License

[MIT](LICENSE.md), as the original. The trade at the token endpoint is the package `trade` of
[squawk](https://github.com/LagrangePointInc/squawk), Copyright 2026 Lagrange Point, Inc., under the Apache License 2.0; its
license and notice are in that repository.

## Security

[SECURITY.md](SECURITY.md)
