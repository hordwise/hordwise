# Choose or write a policy

A policy decides what Hordwise calls compliant, and what counts as ready. This page helps you choose
one, and change it to match your organisation's rules.

## Quick start

There are two built in. `standard` is used unless you ask for `strict`:

```sh
hordwise report --policy strict
```

There is no need to scan again. A policy changes how the results are judged, not the results
themselves.

## Which one to use

| Policy | Choose it to find |
| --- | --- |
| `standard` | What you can and should fix today |
| `strict` | What will be left to do after that |

They differ in two ways. `strict` refuses classical certificates and SSH keys, and it refuses TLS 1.2
even for older clients.

With `strict`, a service that was *Ready* usually becomes *Authentication not ready*. Nothing about the
service has changed, and few organisations can fix it yet. Start with `standard`.

## Write your own

Most organisations have a rule or two of their own. Put only those in a file, and take the rest from a
built-in policy. This one, `my-policy.json`, also refuses AES-128:

```json
{
  "name": "Example Ltd policy",
  "extends": "standard",
  "primitives": {
    "AES-128": { "classification": "non-compliant", "reason": "we require 256-bit keys" }
  }
}
```

Use it as you would a built-in one:

```sh
hordwise report --policy my-policy.json --name www.example.com:443
```

Your reason appears beside whatever it applies to:

```text
  * TLS 1.3 cipher suite: TLS_AES_128_GCM_SHA256
    - AES-128: we require 256-bit keys
```

To see the names you can use, print the built-in policy with `hordwise policy write`.

## Check that it works

A misspelt name would do nothing. This lists the rules that made no difference to your saved results:

```sh
hordwise policy check my-policy.json hordwise.jsonl
```

This returns something like:

```text
1 rule did not affect any of these results:
  3DES, under "primitives"
```

That may be good news: here, no service accepts 3DES. If you expected the rule to matter, check its
spelling.

## If an algorithm is broken

Post-quantum algorithms are young, and one may turn out to be weak. If that happens, you can tell
Hordwise to [stop trusting it](../reference/policies.md#stop-trusting-an-algorithm), and judge your
saved results again within seconds.

## Next

- [Use Hordwise in a script](use-in-scripts.md): judge by your policy on a schedule.
- [Security policies](../reference/policies.md): every rule, and the standards behind the built-in ones.
