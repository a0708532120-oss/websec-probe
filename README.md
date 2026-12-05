# websec-probe

websec-probe attacks a web application the way an attacker would and reports whether the application held. It needs
Node.js 18 or newer and no other packages. Run it from the command line, including in CI with SARIF output, or from a
web UI served on your own machine.

## Responsible use

Run this tool only against systems you own, or systems whose owner has given you written permission to test. It sends
real attack payloads, looks for sensitive files and opens connections to network ports. Doing that to other people's
systems without permission may break the law. Use a test environment when you can. When you cannot, delete the test
data after the run.

The tool contains no exploit code, extracts no data and sends nothing designed to hang a server. You are responsible
for where you point it.

## What it checks

| Check | Question it answers |
|---|---|
| Clickjacking | Can another site put the application in an `iframe`, `object` or `embed`? Reads `X-Frame-Options` and `frame-ancestors` on every page you list, error pages included. |
| Content Security Policy | Does the CSP block inline script, `eval` and unknown script sources? Reports `unsafe-inline`, `unsafe-eval`, wildcards, missing `object-src` and `base-uri`. |
| Stored XSS | Sends 8 payload types into an input (comment, name, title and so on), reads the data back and checks whether it lands unescaped in an HTML page. |
| Reflected XSS | Puts a payload in a URL parameter and checks whether the page echoes it as is. |
| Malicious upload | Uploads an HTML file, a scripted SVG, a file name carrying markup and a disguised `.html.png`, then downloads them. The question is whether a browser would open any of the downloaded files as a page and run the script inside it in the application's own origin. |
| Open redirect | Can a destination parameter (`returnTo`, `next`) send users to a foreign site? Hosts are compared after resolving `Location` like a browser. |
| CSRF | Is a forged request refused? The tool sends your data-changing request with the session cookie, a foreign `Origin` header and no anti-forgery token, much as a hostile page in another tab of the same browser could try to do. |
| CORS | Can foreign pages read responses? |
| Information exposure | Are `.env`, `.git`, backups and similar files readable? Versions, stack traces, source maps? |
| Headers and cookies | `nosniff`, `Referrer-Policy`, HSTS, and the `HttpOnly`, `Secure`, `SameSite` flags of session cookies. |
| SQL injection | Does a quote character surface a SQL syntax error? Do always-true and always-false conditions give different answers? No time delays and no data extraction. |
| Access control (IDOR) | Can account B, or a visitor who is not signed in, read account A's data by changing the id in the URL? Needs `loginB` and `idor`. |
| Open ports | Are admin and database ports (SSH, Remote Desktop, MySQL, Redis and others) reachable on the target host? This step opens TCP connections, unlike the others, so it runs only when the config has a `ports` key. |

Results are `PASS`, `WARN`, `FAIL` or `SKIP`. A run with at least one `FAIL` exits with code 1. In a CI
pipeline that exit code fails the job, which keeps a change with a known flaw from moving on to the next stage.

## Quick start

1. Copy `examples/config.example.json` to `my-app.local.json` (files ending in `.local.json` are ignored by git) and
   edit the address and paths. See [Configuration](#configuration).
2. Put the test account in environment variables, so no password sits in the config file. In PowerShell:

```powershell
$env:WSP_USER = "test-user"
$env:WSP_PASS = "test-password"
node probe.mjs my-app.local.json
```

In bash:

```bash
WSP_USER=test-user WSP_PASS=test-password node probe.mjs my-app.local.json
```

For headers, framing and CORS only (plus open ports when `ports` is set), with no sign-in and no payloads:

```bash
node probe.mjs my-app.local.json --headers-only
```

## Web UI

If you prefer a form to a JSON file, start the web UI on your own machine:

```bash
node web/server.mjs --open
```

On Windows you can double-click `start-ui.cmd`. The command prints a link like `http://127.0.0.1:8686/?token=...` and
`--open` opens it in your browser. The short way, for a site you do not already have a config for:

1. Paste the base URL into the Target panel.
2. Tick the authorization box under "Run".
3. Click "Scan and suggest settings". The tool reads a handful of pages on that address with plain GET requests,
   no sign-in and no payload, and fills in a starting config: the pages to check, a sign-in form if it found one,
   forms it can send a test payload to, and URLs with a query parameter. A note under the button lists what it
   found and what still needs your attention, such as a username and password to type in.
4. Check the fields it filled in, add anything it could not guess (a second test account for access control, an
   upload address, data the application needs that a public crawl cannot see), then click "Run test".

You can skip the scan and fill in the form by hand instead:

1. Enter the base URL and the pages whose headers should be checked.
2. Choose a sign-in method if needed: a sign-in endpoint, an existing token or an existing cookie.
3. Tick the checks you want. Each one opens its own fields, and a wrong value is marked next to the field.
4. Tick the authorization box and click "Run test". Results appear group by group, followed by links to the HTML,
   Markdown and SARIF reports.

Change the port with `--port 8687`. One run at a time is allowed. "Stop" ends the run after the step in progress and
writes no report for it. A scan cannot find everything: a single-page application that draws its screens with
JavaScript, a form behind a login the scan has no account for, or an endpoint called only from another app, need to
be added by hand. The suggested config is a starting point, not a finished one, and you are responsible for
reviewing it before you run it.

A profile is a saved config in the `profiles/` folder (ignored by git). It has the same format as a command-line
config, so `node probe.mjs profiles/my-app.json` works too. "Import JSON config" loads an existing config file into
the form.

Passwords, tokens and cookies are never written to a profile. The UI replaces them with `${WSP_PASS}`,
`${WSP_TOKEN}` or `${WSP_COOKIE}` (account B adds `_B`). The server checks again before writing: values in `token`,
`cookie`, `headers` and in body fields named like a password, token or OTP are replaced with variables. When you run,
the page asks for the missing values. They stay in the open page and in the memory of that run. Leave one empty and
the server reads the environment variable with the same name.

The UI server can send payloads and probe ports, so it is locked down:

- It listens on `127.0.0.1` only. Other machines on the network cannot reach it.
- Each start creates a random access token. Only the link with the token gets a session cookie. Do not share the link.
- It rejects an unknown `Host` header (DNS rebinding) and any state-changing request that does not come from its own
  page.
- The page has a strict CSP and cannot be framed. HTML reports open in a sandbox.

## Reports

Each run writes four files with the same name into `reports/` (change it with `--report-dir <dir>`):

| File | Use |
|---|---|
| `.md` | Read it in an editor or paste it into a ticket. |
| `.html` | Open it in a browser. It contains no script, and payloads in the results are escaped. |
| `.sarif` | Feed it to CI. The format is SARIF 2.1.0, the one `github/codeql-action/upload-sarif` accepts. |
| `.json` | The next run reads it to compare. |

When the folder already holds a run with the same project name, address and mode, the report adds two lists: new
issues and issues no longer seen. An issue that is no longer seen may be fixed, or this run may not have reached the
page, so read the `SKIP` lines too.

## Configuration

A config is a JSON file. Strings may use `${ENVIRONMENT_VARIABLE}`.

| Key | Meaning |
|---|---|
| `name`, `baseUrl` | Project name and base address, for example `https://app.example.com`. |
| `pages` | Pages whose headers are checked. Include the home page, the sign-in page, a page that does not exist and an API path. |
| `login` | How to get a signed-in session, see [Sign-in](#sign-in). Without it, CSRF is skipped and every page is read the way a visitor who has not signed in would see it. |
| `cors` | URLs for the CORS check. Defaults to `pages`. Include an API path that returns user data. |
| `exposure` | `false` turns it off. |
| `storedXss` | Inputs to test. Each item has `name`, `method`, `url`, `body` with `{{PAYLOAD}}` where the payload goes, and `readBack`: URLs that show the saved data. |
| `reflectedXss` | Items with a `url` that has `{{PAYLOAD}}` in a parameter. |
| `upload` | `url`, `fileField`, `extraFields`, `idPath` (where the file id is in the JSON response, for example `message.attachment.id`), `downloadUrl` (with `{{ID}}`). |
| `openRedirect` | Items with a `url` that has `{{URL}}` in the destination parameter. |
| `csrf` | Data-changing requests to replay from a foreign origin: `url`, `method`, `body`. |
| `sql` | Places to test for SQL injection: `name`, `url`, `method`, `body`, with `{{PAYLOAD}}` in the URL or the body. |
| `loginB` | A second account, same shape as `login`. Used by `idor`. |
| `idor` | Access control items, see [Ports and access control](#ports-and-access-control). |
| `ports` | Present (even as `{}`) to probe open ports on the target host. No key, no probe. |
| `delayMs` | Pause between requests, for targets that limit request rates. |

See `examples/config.example.json`. For a config that works against the bundled sample server, see the
`config` function in `test/self-test.mjs`.

## Sign-in

`login` accepts the keys below. Put passwords, cookies and tokens in environment variables, because config files get
copied around and committed. The tool does not print these values.

| Key | Meaning |
|---|---|
| `url`, `method`, `body` | Call a sign-in endpoint. The session cookie is kept for later steps. |
| `format` | `"form"` sends `body` as `application/x-www-form-urlencoded`. The default is JSON. |
| `tokenFromJson` | Path to the token in the JSON response, for example `data.accessToken`. It is sent as `Authorization: Bearer`. |
| `token` | An existing token, no `url` needed. |
| `cookie` | An existing session cookie, as `"name=value; name2=value2"`. Useful with OTP or single sign-on. |
| `headers` | Extra headers sent with every request of the session, such as a test API key. |
| `csrf` | Fetch an anti-forgery token: `url` plus one of `fromCookie`, `fromJson`, `fromHtml` (a regular expression whose first group is the token). Send it with `header` (header name) or `field` (field name in the sign-in `body`). |
| `verify` | A path only a signed-in user can call. The tool calls it to confirm that the session works. |

A form sign-in with a CSRF token:

```json
"login": {
  "url": "/login",
  "format": "form",
  "body": { "username": "${WSP_USER}", "password": "${WSP_PASS}" },
  "csrf": { "url": "/login", "fromHtml": "name=\"_csrf\" value=\"([^\"]+)\"", "field": "_csrf", "header": "X-CSRF-Token" },
  "verify": "/api/me"
}
```

A cookie copied from the browser:

```json
"login": { "cookie": "${WSP_COOKIE}", "verify": "/api/me" }
```

Session cookies and headers are sent only to the origin of `baseUrl` and of `login.url`. An absolute address on
another origin (`127.0.0.1` when `baseUrl` says `localhost`, for instance) is called without the session.

## Ports and access control

### Open ports

Add `ports` to try TCP connections to common admin and database ports (the list is in `src/check-ports.mjs`). Only
the host of `baseUrl` is probed. No other host and no address range is touched.

```json
"ports": {}
```

Internal hosts are probed right away: `localhost`, `127.0.0.1`, the private ranges `10.`, `172.16.` to `172.31.`,
`192.168.`, and names ending in `.local`, `.localhost` or `.test`. A public host is skipped until you confirm that
you may test it:

```json
"ports": { "confirmPublic": true, "timeoutMs": 800 }
```

An open database or plain-text service port is a `FAIL`. SSH, SMTP and Remote Desktop are a `WARN`, because remote
administration through them can be intended. Close what outside users do not need, or restrict it with a firewall or
VPN.

### Access control (IDOR)

You need two test accounts: A in `login`, B in `loginB`. Each `idor` item has `name`, `url` (with `{{ID}}`) and one
of two ways to get an id that belongs to A: `sampleId` (an existing id) or `create` (`url`, `method`, `body`,
`idPath`) to create a new record as A.

```json
"loginB": { "url": "/api/auth/login", "method": "POST", "body": { "username": "${WSP_USER_B}", "password": "${WSP_PASS_B}" } },
"idor": [
  {
    "name": "view another user's order",
    "url": "/api/orders/{{ID}}",
    "create": { "url": "/api/orders", "method": "POST", "body": { "product": "test" }, "idPath": "id" }
  }
]
```

The tool creates an order as A, then tries to read it as B and as a visitor who is not signed in. If A can read it
and either of the others can too, the line is a `FAIL`.

## Browser check

XSS happens when the front end draws data into the page, and the command line only sees what the server returns. This
part needs a real browser.

1. Plant payloads: type each line below into the application's inputs, or let the `storedXss` step send them.

```
<script>window.__wsp="1"</script>
<img src=x onerror="window.__wsp='1'">
"><svg/onload=window.__wsp="1">
<a href="javascript:window.__wsp='1'">click</a>
<iframe srcdoc="<script>parent.__wsp='1'</script>"></iframe>
```

2. Open the page that displays the data, signed in as a viewer.
3. Press F12, open the Console and paste the content of `tools/scan-dom.js`. A safe application shows `payloadRan` as
   `null`, every count as 0 and `shownAsText` as `true`.
4. Test the second line of defence: create an inline `<script>` and an `<img onerror>` from the Console, and load a
   script from a foreign site. A good CSP blocks all three and the Console says "Refused to execute".

### Clickjacking in a browser

```bash
node tools/attacker-page.mjs http://localhost:3000/login https://app.example.com/login
```

Open `http://127.0.0.1:4000` and press F12. With a safe application the red frames stay empty and the Console names
`frame-ancestors` or `X-Frame-Options`. With a vulnerable one the sign-in page appears inside the frame.

## Self-test

```bash
node test/self-test.mjs
node test/self-test-web.mjs
```

The first script starts two sample servers, one with planted flaws and one without. Every planted flaw must be found,
and the safe server must produce no `FAIL`. It also tests reports, run comparison and the sign-in methods. The second
tests the web UI: access token, `Host` and `Origin` checks, report paths, profiles with no password on disk, one run
at a time, stopping half-way, and a light run of the tool against the UI server. Run both after every change. The
sample servers can also be started by hand with `node test/sample-server.mjs vulnerable` or `safe`.

## Reading the results

- XSS `FAIL`: the payload sits unescaped in an HTML page. Escape on output (`<` becomes `&lt;`), use `textContent`
  instead of `innerHTML`, and keep user data out of `dangerouslySetInnerHTML`.
- XSS `PASS` on JSON: the server returned the payload verbatim as `application/json` with `nosniff`. That is safe when
  the front end renders it through an auto-escaping framework such as React or Vue. Still run the browser check.
- Clickjacking `FAIL`: set `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'` on every
  response, error pages and downloads included.
- CSP `FAIL`: remove `'unsafe-inline'` and wildcards from `script-src`, set `object-src 'none'` and
  `base-uri 'self'`.
- Open redirect `FAIL`: accept internal paths only, or resolve the destination with `new URL()` and compare the host
  with an allow list. Checking the start of the string lets `//evil.example` and `https://your-host@evil.example`
  through.
- CORS `FAIL`: do not copy the request `Origin` into `Access-Control-Allow-Origin`. Compare it with a fixed list.
- Exposure `FAIL`: remove the file from the web root or block it in the web server. Change every password and key in
  an `.env` file that was readable. Turn debug mode off in production to hide stack traces.
- SQL injection `FAIL`: use prepared statements for every query that contains user data. Filtering quote characters
  is not a fix on its own.
- Access control `FAIL`: every API that reads or changes a record by id must check that the record belongs to the
  caller. Checking that the caller is signed in is not enough.
- A web application firewall in front of the target may block payloads before they reach the application. To test the
  application itself, point the tool at an internal address that bypasses the firewall.

## Limits

- This is no substitute for a professional penetration test. It catches common flaws and configuration mistakes.
- DOM-based XSS (front-end script building HTML from strings) shows up only in the browser check.
- Multi-step sign-in (OTP, single sign-on) is not automated. Sign in by hand and pass the cookie or token in `login`,
  or use a test account without OTP.
- A CSRF token carried in a body field is filled in at sign-in only. Later requests send the token as a header.
- The exposure step looks at a fixed list of paths in `src/check-exposure.mjs`.
- The self-test checks the structure of SARIF files. They have not been uploaded to GitHub yet.
- SQL injection is detected through syntax errors and true/false differences. Headers and cookies are not tested, and
  flaws that only time delays reveal are missed.
- The port probe tries a fixed list of ports on the host of `baseUrl`.
- IDOR items use `GET` by default. To test changing or deleting another user's data, set `method` on the item. Records
  made by `create` stay in the system after the test.

## License

MIT, see `LICENSE`. You may use, change and redistribute the code, including in commercial products, as long as you
keep the copyright notice. The software comes as is, without warranty.
