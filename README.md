# FormPoison <div align ="center"></div><p><sub><sup><sub>Latest update: 15.12.2026, 20:42 (GMT+2)</sub></sup></sub></p>

<p align="center">
  <img src="FormPoison-logo.png" width=500/>
</p>

Smart form-focused XSS fuzzer built from practical experience with data validation flawsin real-world web application testing.

The primary goal of FormPoison is to maximize XSS attack surface coverage by focusing on user-controlled forms, reflected inputs, frontend behavior and validation weaknesses. The tool stands out for its nearly complete control over fuzzing. You decide where and what to inject each iteration!

Project mentioned by <a href="https://www.blackhatethicalhacking.com/tools/formpoison">Black Hat Ethical Hacking</a> in the article.

<img width="3840" height="5" alt="image" src="https://github.com/user-attachments/assets/095747bf-951b-4215-bef7-8ba92d2ec691" />

## Features

- XSS-focused payload engine
- Reflection detection and validation
- DOM sink identification
- Interactive injection mode
- Login and authenticated testing
- CSP bypass
- WAF bypass
- Headless execution verification <sup>New!</sup>
- Encoding confusion payloads
- High-speed brute mode
- Diff-based detection <sup>New!</sup>
- SQLi module <sup>New!</sup>

## Installation

<pre><code>git clone https://github.com/csshark/FormPoison.git
cd FormPoison

pip install -r requirements.txt
pip install webdriver-manager</code></pre>

<img width="3840" height="5" alt="image" src="https://github.com/user-attachments/assets/095747bf-951b-4215-bef7-8ba92d2ec691" />

## Quick Start

Basic attack (use `--verbose` flag **always**) :

<pre><code>python3 formpoison.py https://target.com --verbose</code></pre>

Target a specific field:

<pre><code>python3 formpoison.py https://target.com/contact --fieldname "Message" --filter "script,onerror,svg" --verbose
</code></pre>

Use SQL module for fuzzing:

<pre><code>python3 formpoison.py https://target.com/contact --fieldname "Message" -t SQL</code></pre>

**Important**: FormPoison has false-positives reduction, but each app behaves different. Always verify output manually, fuzzer can make mistakes.
<img width="3840" height="5" alt="image" src="https://github.com/user-attachments/assets/095747bf-951b-4215-bef7-8ba92d2ec691" />

## Useful Options
<div align="center">

  
| Flag | Description |
|------|-------------|
| --url-param | Target an URL parameter | 
| --csp-bypass | Generate and use CSP bypass payloads | 
| --interactive | Manual injection placement (**main feature**) |
| --fieldname | Target a specific field |
| --filter | Use payloads matching keyword/phrase |
| --cookies | Authenticated testing |
| --login | Login workflow testing |
| --verbose | Real-time output |
| --brute | Maximum throughput mode |
</div>
Display all available options:

<pre><code>python3 formpoison.py -h</code></pre>
<img width="3840" height="5" alt="image" src="https://github.com/user-attachments/assets/095747bf-951b-4215-bef7-8ba92d2ec691" />

## Examples

Authentication required:

<pre><code>python3 formpoison.py https://target.com/profile --cookies "SESSIONID=value"</code></pre>

Interactive mode:

<pre><code>python3 formpoison.py https://target.com --interactive</code></pre>

Custom payloads file:

<pre><code>python3 formpoison.py https://target.com -p payloads.json</code></pre>

You want to perform SQL fuzzing instead:

<pre><code>python3 formpoison.py https://target.com -t SQL --verbose</code></pre>
## Contributing

Contributions are welcome through Issues and Pull Requests.

<br>
<br>
<br>
<br>
<br>
<br>


InjOy! 💉
