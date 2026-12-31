# HTTP SSHSIG signer

A small, standalone reference implementation for SSH-signed Git commits and tags from ephemeral cloud development machines. Git continues to create and push genuine Git objects: only the cryptographic signing operation crosses an HTTPS boundary. The signer does **not** have GitHub credentials.

## How it works

`git commit -S` invokes an `ssh-keygen`-compatible Python helper. It hashes Git's unsigned payload locally (SHA-512), sends exactly 64 digest bytes via `POST /v1/sign`, and receives an armored OpenSSH SSHSIG v1 signature. The Worker constructs the fixed `git` namespace and `sha512` algorithm envelope and signs using Ed25519 with the runtime's Web Crypto API. The helper verifies the response against the **caller-pinned public key** using real `ssh-keygen` before returning it to Git. Verification commands are delegated to OpenSSH locally. Git's normal push credentials and branch protections are unchanged.

## Before using

This is a sample, not an independently audited signing service or hardware-backed KMS. Workers secrets keep key material out of development VMs, but Worker code and deployment administrators are trusted. Anyone able to reach the authorized endpoint with an active credential can request signatures over arbitrary Git-domain digests; a signature indicates the signing identity, not human review, correct authorship, repository membership, or policy compliance. The request is not repository-bound. Use one deployment/key per trust boundary, separate revocable client credentials, signing-only keys, and GitHub branch protection. Do not enroll this key as an authentication key. Cloudflare rate limits are approximate per location, not a worldwide hard spend cap. Do not log credentials or request headers. Never publish generated secrets, configuration with real tokens, local machine identity, or actual deployment URLs.

## Prerequisites and tests

Node.js 22 or newer, Python 3.9 or newer, Git 2.34 or newer, OpenSSH with SSHSIG support. The client uses only the standard library; the Worker has no runtime package dependencies. Wrangler is a development/deployment dependency.

```sh
npm ci
npm test
```

The tests run a disposable loopback HTTP server using the actual Worker handler, invoke real Git and OpenSSH, and check authorization, digest bounds, revoked credentials, rate limits and mismatched public keys. No real keys or production repositories are used.

## Deploy one signing identity

1. Manually register a GitHub machine user for the automation identity, with a verified email. (GitHub does not permit automated account registration.) Alternatively, register a separate signing key on an account you already control, if that attribution is intended.
2. On a trusted administrator machine, use a new **private** directory outside the checked-out source tree. The script refuses an existing directory and writes files with restrictive permissions, without printing private values.

```sh
node scripts/generate-material.mjs "$HOME/.config/http-sshsig-private" cloud
```

   `signing-key.pub` is public. The other files must remain private: `signing-key.jwk` (Worker key), `auth-tokens.json` (token hash map) and `client.token` (raw client token). Back up the private key in an approved secret manager. Do not put this directory in Git or upload it as a chat attachment.
3. Add **only** the contents of `signing-key.pub` to the automation account at [GitHub SSH and GPG keys](https://github.com/settings/keys) → **New SSH key** → **Signing Key**. Copy the account's verified email or GitHub-assigned noreply address from Settings → Emails. Do not add the key as an authentication key. Existing push credentials do not need to change.
4. In `wrangler.jsonc` select a unique Worker name and your own unused rate-limit namespace identifier. The sample's default name/namespace are not production recommendations. The Worker fails closed until both secrets are configured. Deploy with your Cloudflare account (free tier where available; review any billing changes yourself):

```sh
npx wrangler login
npx wrangler deploy
npx wrangler secret put SIGNING_KEY_JWK < "$HOME/.config/http-sshsig-private/signing-key.jwk"
npx wrangler secret put AUTH_TOKENS_JSON < "$HOME/.config/http-sshsig-private/auth-tokens.json"
```

   Record the HTTPS endpoint `https://<your-worker-domain>/v1/sign`. Test with a disposable Git repository and the designated identity before enrolling any real repository. Do not enable Git-integrated automatic deployments until you have decided who may modify the signer. Restrict deployments to trusted manual/admin workflows. Removing or rotating an authorization ID in `AUTH_TOKENS_JSON` revokes access after the update is deployed. To add callers, generate 32 random bytes as lowercase hex (for example `openssl rand -hex 32` redirected to a mode-0600 private file), store the SHA-256 of the exact 64-character token string (no newline) under an ID, and update the secret. Do not regenerate the signing key when rotating a token.
5. In Codex Cloud's saved environment config, set `HTTP_SSH_SIGNER_TOKEN` as an **HTTP/network secret** for the exact worker hostname, not a direct environment variable. Use the raw token from `client.token` in the private secret form; never put it in a prompt. Set `HTTP_SSH_SIGNER_URL` as a regular environment variable. For other cloud environments, use a protected HTTP credential or runtime secret injection; direct tokens are accessible to the process and should not be committed. The proxy must substitute the placeholder in the HTTPS Authorization header.
6. Install `bin/http-ssh-sign` and the public key only into the saved cloud environment (do not install secrets). Configure within the intended checkout; example using paths under the cloud task's home. Replace the placeholders with the actual automation account identity. Use absolute paths for Git's program and key, and check that any environment-provided `GIT_AUTHOR_*` or `GIT_COMMITTER_*` values do not override your intended identity. Do not modify the user's ordinary local Git config.

```sh
install -d -m 700 "$HOME/.local/bin" "$HOME/.ssh"
install -m 755 bin/http-ssh-sign "$HOME/.local/bin/http-ssh-sign"
install -m 644 /path/to/signing-key.pub "$HOME/.ssh/http-signer.pub"
cd /path/to/automation-repo
git config --local user.name 'Example Automation'
git config --local user.email '<actual verified automation email>'
git config --local gpg.format ssh
git config --local gpg.ssh.program "$HOME/.local/bin/http-ssh-sign"
git config --local user.signingkey "$HOME/.ssh/http-signer.pub"
git config --local commit.gpgsign true
# Optional: only for repositories where automated tag creation is intended.
# git config --local tag.gpgsign true
```

   Add the public key to a trusted allowed-signers file separate from the repository if local `git verify-commit` is desired, e.g. `printf '%s ' '<verified email>' > allowed_signers; cat ~/.ssh/http-signer.pub >> allowed_signers`, then `git config --local gpg.ssh.allowedSignersFile /absolute/path/to/allowed_signers`. Keep other trusted principals as appropriate.
7. Publish the saved Cloud environment, open a fresh task, and check `git var GIT_AUTHOR_IDENT` and `git var GIT_COMMITTER_IDENT` (these contain public identity information). On a throwaway branch or test repository, make an explicitly signed empty commit; verify it locally and push via the normal GitHub connection. Check its GitHub verification object (`gh api repos/OWNER/REPO/commits/SHA --jq '.commit.verification | {verified,reason}'`). Verify the GitHub author and signer are the intended account and check that endpoint outage/revoked token blocks signing. Only then apply to normal development. Do not weaken branch protections, disable signing or bypass commit hooks if signing fails. Existing environments/tasks might need explicit configuration or a new published environment to pick up changes.

## Related work

- [pavlov-net/ssh-agent-proxy](https://github.com/pavlov-net/ssh-agent-proxy) exposes a localhost signing proxy backed by a host SSH agent; useful for local containers, not a drop-in hosted, token-scoped Worker.
- [husobee/secure-git-signer](https://github.com/husobee/secure-git-signer) demonstrates remote Git signing in an AWS Nitro Enclave; stronger attestable key isolation, more infrastructure.
- [Turnkey CLI](https://github.com/tkhq/tk/blob/main/docs/git-signing.md) supports remote SSH Git signing through its provider; an alternative if a managed service is preferred.
- [OpenSSH SSHSIG format](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig), [Git configuration](https://git-scm.com/docs/git-config), [Cloudflare Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/), [Codex Cloud HTTP secrets](https://learn.chatgpt.com/docs/environments/cloud-environments#configure-environment-variables-and-network-secrets).

This sample implements the small Worker protocol and client independently, rather than incorporating third-party source.
