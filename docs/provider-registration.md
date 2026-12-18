# Google and GitHub sign-in

Create one Google Cloud project and one GitHub OAuth app per row. Use a web
client with an External audience on Google. Request only `openid email`.
Leave the GitHub scopes empty and device flow disabled. Use a dedicated
login app even if the product already connects to GitHub for other purposes.

| Application | Origin | Credential location |
| --- | --- | --- |
| Restless Murmur Dev | `http://127.0.0.1:52700` | Private development store for Restless |
| Verber Dev | `http://127.0.0.1:52800` | Private development store for Verber |
| Restless Murmur | `https://restlessmurmur.com` | Secrets Manager under `ankh/restless/` |
| Verber | `https://verber.ai` | Secrets Manager under `ankh/verber/` |

Use the origin plus `/` for the homepage. Append
`/api/v1/auth/providers/google/callback` or
`/api/v1/auth/providers/github/callback` to the origin for the callback.
Use the exact registered port and hostname throughout the browser flow.
Run the `registered_callbacks` test after changing an origin.

## Production support and mail

Restless Murmur and Verber share one Google consent contact, Hallucigen
Support (`support@hallucigen.ai`). Each product has its own customer
accounts, provider registrations, callback URLs and credentials. Use the
product name and logo on each consent screen.

| Product | Google Cloud project | GitHub organization | Developer contact and privacy enquiries |
| --- | --- | --- | --- |
| Restless Murmur | `restless-murmur-production` | `restlessmurmur` | `support@restlessmurmur.com` |
| Verber | `verber-production` | `verberai` | `support@verber.ai` |

To change the consent contact, sign in as Hallucigen Support. Open Google
Auth Platform → Branding in each project. Select the shared address under
User support email. Keep the product address under Developer contact
information. Save, then check both fields from the project owner's account.
Changing the Google login alone leaves the saved branding unchanged.

Cloudflare Email Routing forwards all three support addresses. Check its
activity log for inbound delivery failures. For outgoing account mail,
check Amazon SES in `us-east-1`. Each product sends from `no-reply` at
its own domain and uses `mail.<product-domain>` for the envelope sender.
Run `uv run ./infra.py mail diff --product restless` or substitute `verber`
in the infrastructure checkout to check SES and DNS without changing them.

## Access and configuration

Record each project ID, client ID, owner, backup administrator, support
address and secret reference in the private inventory. Keep secrets out
of the inventory and console output. Arrange the following access.

- Google Cloud administrators configure the OAuth client, audience, brand
  and scopes. A verified Search Console owner confirms each public domain.
  Arrange a DNS change if verification requires a TXT record.
- The GitHub app owner or organization administrator registers the app.
  Check the displayed publisher, homepage and requested access.
- The release operator manages one secret per product and provider. Append
  `google` or `github` to the production prefix. Each secret contains
  `client_id` and `client_secret`. Give the task execution role read access
  only to the selected secrets for that product.

Inject each pair into the server as `ANKH_GOOGLE_CLIENT_ID` and
`ANKH_GOOGLE_CLIENT_SECRET`, or `ANKH_GITHUB_CLIENT_ID` and
`ANKH_GITHUB_CLIENT_SECRET`. Omit both values for an unconfigured provider.
Ankh rejects incomplete pairs. Check rollout controls separately with
`rcli providers status` or `vadmin providers status`.

## Draft public copy

### Restless Murmur

Sign in with Google or GitHub to reach your Restless Murmur account.
New listeners still follow the usual waitlist and trial rules.
To use your existing account, sign in as usual and connect the provider
in Settings.

### Verber

Use Google or GitHub to sign in to Verber. You still need a username.
Signing up does not grant access to Verber Privacy. Download the latest
Privacy Desktop to sign in through your browser.

### Privacy and support for both products

When you sign in, we use your provider's account identifier to find your
account. We may suggest a contact address or username from your profile.
We verify the contact address separately. We discard the provider tokens
after verification. We do not request access to your repositories or mail.

You can disconnect a provider in Settings once you have another way to
sign in. Closing your account removes its provider links and recovery codes.
Save your recovery codes separately. If you lose access to a provider,
use a code to set a password and remove the lost provider. Support cannot
restore access with your email address alone.
