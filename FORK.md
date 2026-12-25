# This fork

Of <https://github.com/simonostendorf/kubelet-credential-provider-vault>, by Simon Ostendorf, MIT. The license and its notice
are unchanged in [LICENSE.md](LICENSE.md), and the original's history is this repository's.

**Last compared with the original at:** `5197641727f240da99654fa83a486c36ce428fa5` (2026-09-29). The changes since are read
regularly; each is taken or left with a line here, and this commit is then moved.

| The original | Here |
|---|---|
| The exchange with the kubelet, and the answer's form | kept; the answer is to be used once and not kept |
| Flags, environment variables, a `.env` file and a settings file | one settings file, unknown and missing settings refused; nothing else is read |
| Vault's client library, the Kubernetes sign-in, one fixed secret for every app | plain requests: a trade at a token endpoint, a JWT sign-in, the one login that sign-in names, and the sign-in ended |
| `username` and `password` as the secret's fields | a Docker login document, of which only the entry for the image's registry is used |
| Skipping certificate checks as an option | no such option; one certificate file, no redirects, no proxy |
| A failure when the store is down | an entry without a login, unless somebody refused |
| A log file with the tokens and the login at debug level | one line of fixed words and numbers to the machine's log |
| A test against k3s and Vault in development mode | tests of every answer, and one on a real machine with Keycloak and OpenBao |

The module keeps the original's name, so that a change can go either way.
