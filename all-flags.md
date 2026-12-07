# FormPoison — CLI Flags

| Flag | Description | Example value / usage |
|---|---|---|
| `url` | Target form or page URL to test (required argument). | `https://example.com/login` |
| `--no-banner` | Skip the startup banner animation. | `--no-banner` |
| `--interactive` | Enable interactive mode for greater control over testing. | `--interactive` |
| `-t`, `--threat` | Threat category to test (`HTML`, `Java`, `SQL`). | `--threat HTML` |
| `-p`, `--payloads` | Path to the custom JSON payload file. | `--payloads custom_payloads.json` |
| `--cookies` | Send custom HTTP cookies with requests. | `--cookies "session=abc123; theme=dark"` |
| `-ua`, `--user-agent` | Specify a custom User-Agent or use `random`. | `--user-agent random` |
| `--proxy` | Route requests through an HTTP proxy (auth supported). | `--proxy http://127.0.0.1:8080` |
| `--ssl-cert` | Path to the client SSL certificate. | `--ssl-cert cert.pem` |
| `--ssl-key` | Path to the client SSL private key. | `--ssl-key key.pem` |
| `--ssl-verify` | Enable SSL certificate verification. | `--ssl-verify` |
| `--mXSS` | Test for Mutation XSS (mXSS) vulnerabilities. | `--mXSS` |
| `--brute` | Enable maximum-speed testing mode. | `--brute` |
| `--concurrent` | `brute` flag: maximum number of concurrent HTTP requests. | `--concurrent 100` |
| `--timeout` | `brute` flag: request timeout in seconds. | `--timeout 30` |
| `--batch-size` | `brute` flag: number of requests per batch. | `--batch-size 200` |
| `--batch-delay` | `brute` flag: delay between request batches (seconds). | `--batch-delay 2` |
| `--retries` | `brute` flag: maximum number of retries for failed requests. | `--retries 5` |
| `--method` | HTTP method used for testing. | `--method POST` |
| `--filter` | Filter payloads by one or more patterns. | `--filter "<script>,onclick"` |
| `--login` | Enable login form testing for username and password fields. | `--login` |
| `--verbose` | Enable verbose output. | `--verbose` |
| `--verbose-all` | Enable verbose output including response bodies. | `--verbose-all` |
| `--fieldname` | Test only the specified input field. | `--fieldname username` |
| `--filemode` | Test filename-based XSS in file upload forms. | `--filemode` |
| `-s`, `--seconds` | Delay between requests (seconds). | `--seconds 0.5` |
| `--waf-bypass` | Generate payloads designed to bypass WAF protections. | `--waf-bypass` |
| `--csp-bypass` | Generate payloads targeting CSP bypass techniques. Recommended to use with `--url-param`. | `--csp-bypass` |
| `--sanitizer-bypass` | Generate payloads to test HTML sanitizer bypasses. | `--sanitizer-bypass` |
| `--encoder-bypass` | Generate payloads using encoding bypass techniques. | `--encoder-bypass` |
| `--encoding-confusion` | Generate payloads exploiting character encoding ambiguities. | `--encoding-confusion` |
| `--size-overflow` | Generate oversized payloads to test input size limits. | `--size-overflow` |
| `--url-param` | Analyze and test URL query parameters. | `--url-param` |
| `--url-param-name` | Target a specific URL query parameter. | `--url-param-name search` |
| `--csp-directive` | Specify the CSP directive to target. | `--csp-directive script-src` |
| `--csp-value` | Specify the CSP value to inject. | `--csp-value "'unsafe-inline'"` |
