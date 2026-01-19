
# Overview

**Module Name:** `xss_reflected`  
**Requires Sink:** None

*Reflected Cross-Site Scripting (XSS) is a vulnerability where user input is immediately reflected back in the web page response without proper encoding. This allows attackers to inject malicious scripts that execute in victims' browsers.*

FlawFactory's XSS module creates real reflected XSS vulnerabilities by directly including user input in HTML, JavaScript, or JSON responses without proper encoding.

### Supported Placements

| Placement     | Description      | Example Request                          |
| ------------- | ---------------- | ---------------------------------------- |
| `query_param` | URL query string | `GET /search?q=test`                     |
| `path_param`  | URL path segment | `GET /user/test` (requires url encoding) |
| `form_field`  | POST form data   | `POST /search` with `query=test`         |
| `json_field`  | JSON body field  | `POST /api/search` with `{"q": "test"}`  |
| `header`      | HTTP header      | `Referer: test`                          |
***Note:** `cookie` placement is not supported for XSS as cookies are typically not reflected.*

# Configuration Options

### `context` (string)

Defines where the input is reflected in the HTML/JS structure. This determines what kind of payload will work.

| Value       | Description                  | Typical Payloads                   |
| ----------- | ---------------------------- | ---------------------------------- |
| `body`      | Inside HTML body tags        | `<script>`, `<img onerror>`        |
| `attribute` | Inside HTML attribute values | `" onmouseover="`, `' onfocus='`   |
| `script`    | Inside JavaScript code       | `'; alert(1);//`, `"; alert(1);//` |

> **Default:** `body`

### `encoding` (string)

Intentionally weak or incomplete encoding. These represent flawed protection mechanisms.

| Value             | Description                             | What It Filters           | Bypass Method                                         |
| ----------------- | --------------------------------------- | ------------------------- | ----------------------------------------------------- |
| `none`            | No encoding                             | Nothing                   | N/A - fully vulnerable                                |
| `incomplete_html` | Only encodes `<` and `>`                | Angle brackets            | Event handlers in attributes                          |
| `incomplete_js`   | Only escapes single quotes              | Single quotes             | Double quotes, backticks                              |
| `weak_encode`     | Case-sensitive blocklist for `<script>` | Lowercase `<script>` tags | Mixed case (`<ScRiPt>`) or alt tags (`<img onerror>`) |

> **Default:** `none`

Details about encoding behaviors:

1. `incomplete_js`

```
Input:  <script>alert(1)</script>
Output: &lt;script&gt;alert(1)&lt;/script&gt;

Input:  " onmouseover="alert(1)
Output: " onmouseover="alert(1)  (quotes not encoded)
```

2. `incomplete_js`

```
Input:  '; alert(1);//
Output: \'; alert(1);//  (single quote escaped)

Input:  "; alert(1);//
Output: "; alert(1);//  (double quote NOT escaped)
```

3. `weak_encode`

```
Input:  <script>alert(1)</script>
Output: &lt;script&gt;alert(1)....
```

### `template` (string)

Custom HTML template with `{input}` placeholder. If not provided, a default template for the context is used.

```yaml
template: "<div class='user-content'>{input}</div>"
```

# Context-Specific Behavior

### 1. Body Context

Input is placed directly in the HTML body. This can be exploited with direct HTML/script injection

**Default template:**

```html
<div class="result">
    <h2>Search Results</h2>
    <p>You searched for: {input}</p>
    <p>No results found.</p>
</div>
```

### 2. Attribute Context

Input is placed inside HTML attribute values. This can be exploited with attribute escape and event handlers

**Default template:**

```html
<div class="result">
    <input type="text" value="{input}" class="search-box">
    <img src="/images/search.png" alt="Search for {input}">
    <a href="/search?q={input}">Search again</a>
</div>
```

### 3. Script Context

Input is placed inside JavaScript code. This can be exploited with JavaScript string escape and code injection

**Default template:**

```html
<script>
    var searchTerm = '{input}';
    var config = {
        query: "{input}",
        timestamp: Date.now()
    };
    console.log("Searching for: " + searchTerm);
</script>
```

# Configuration Examples

### Basic Body XSS

```yaml
app:
  name: "XSS Lab 1"
  port: 8081

endpoints:
  - path: /search
    method: GET
    response_type: html
    vulnerabilities:
      - type: xss_reflected
        placement: query_param
        param: q
        config:
          context: body
          encoding: none
```

Request: `GET /search?q=<script>alert(1)</script>`

```html
<div class="result">
    <h2>Search Results</h2>
    <p>You searched for: <script>alert(1)</script></p>
    <p>No results found.</p>
</div>
```

### Attribute Context XSS

```yaml
app:
  name: "XSS Lab 2"
  port: 8082

endpoints:
  - path: /profile
    method: GET
    response_type: html
    vulnerabilities:
      - type: xss_reflected
        placement: query_param
        param: name
        config:
          context: attribute
          encoding: none
```

### JavaScript Context XSS

```yaml
app:
  name: "XSS Lab 3"
  port: 8083

endpoints:
  - path: /analytics
    method: GET
    response_type: html
    vulnerabilities:
      - type: xss_reflected
        placement: query_param
        param: ref
        config:
          context: script
          encoding: none
```

### JSON Response XSS

```yaml
app:
  name: "XSS Lab 4"
  port: 8084

endpoints:
  - path: /api/search
    method: GET
    response_type: json
    vulnerabilities:
      - type: xss_reflected
        placement: query_param
        param: q
        config:
          context: json
          encoding: none
```

When using JSON response type, this is an example of what will be returned:

```json
{
  "reflected": "<div class=\"result\">...",
  "input": "<script>alert(1)</script>",
  "context": "body"
}
```

### Custom Template

```yaml
app:
  name: "XSS Lab 5"
  port: 8085

endpoints:
  - path: /welcome
    method: GET
    response_type: html
    vulnerabilities:
      - type: xss_reflected
        placement: query_param
        param: name
        config:
          context: body
          template: |
            <!DOCTYPE html>
            <html>
            <head><title>Welcome</title></head>
            <body>
              <h1>Hello, {input}!</h1>
              <p>Welcome to our site.</p>
            </body>
            </html>
```

### With Incomplete HTML Filter

```yaml
app:
  name: "XSS Lab 6"
  port: 8086

endpoints:
  - path: /filtered-search
    method: GET
    response_type: html
    vulnerabilities:
      - type: xss_reflected
        placement: query_param
        param: q
        config:
          context: body
          encoding: incomplete_html
```

*This filters `<` and `>` but allows attribute-based vectors in the attribute context.*

### Form Field Input

```yaml
app:
  name: "XSS Lab 7"
  port: 8087

endpoints:
  - path: /comment
    method: POST
    response_type: html
    vulnerabilities:
      - type: xss_reflected
        placement: form_field
        param: comment
        config:
          context: body
          encoding: none
```

### Header-Based XSS

```yaml
app:
  name: "XSS Lab 8"
  port: 8088

endpoints:
  - path: /error
    method: GET
    response_type: html
    vulnerabilities:
      - type: xss_reflected
        placement: header
        param: Referer
        config:
          context: body
          encoding: none
          template: "<p>Referred from: {input}</p>"
```

---