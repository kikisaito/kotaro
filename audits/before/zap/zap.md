# ZAP Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 0 |
| Medium | 0 |
| Low | 3 |
| Informational | 4 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Info | Informational | http://vampi-vulnerable:5000 | Percentage of responses with status code 2xx | 53 % |
| Info | Exceeded Low | http://vampi-vulnerable:5000 | Percentage of responses with status code 4xx | 46 % |
| Info | Informational | http://vampi-vulnerable:5000 | Percentage of endpoints with content type application/json | 20 % |
| Info | Informational | http://vampi-vulnerable:5000 | Percentage of endpoints with content type application/problem+json | 80 % |
| Info | Informational | http://vampi-vulnerable:5000 | Percentage of endpoints with method DELETE | 4 % |
| Info | Informational | http://vampi-vulnerable:5000 | Percentage of endpoints with method GET | 73 % |
| Info | Informational | http://vampi-vulnerable:5000 | Percentage of endpoints with method POST | 13 % |
| Info | Informational | http://vampi-vulnerable:5000 | Percentage of endpoints with method PUT | 8 % |
| Info | Informational | http://vampi-vulnerable:5000 | Count of total endpoints | 45    |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| Cross-Origin-Resource-Policy Header Missing or Invalid | Low | Systemic |
| Server Leaks Version Information via "Server" HTTP Response Header Field | Low | Systemic |
| X-Content-Type-Options Header Missing | Low | Systemic |
| A Client Error response code was returned by the server | Informational | 37 |
| Authentication Request Identified | Informational | 1 |
| Non-Storable Content | Informational | Systemic |
| Storable and Cacheable Content | Informational | Systemic |




## Alert Detail



### [ Cross-Origin-Resource-Policy Header Missing or Invalid ](https://www.zaproxy.org/docs/alerts/90004/)



##### Low (Medium)

### Description

Cross-Origin-Resource-Policy header is an opt-in header designed to counter side-channels attacks like Spectre. Resource should be specifically set as shareable amongst different origins.

* URL: http://vampi-vulnerable:5000/
  * Node Name: `http://vampi-vulnerable:5000/`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/createdb
  * Node Name: `http://vampi-vulnerable:5000/createdb`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1
  * Node Name: `http://vampi-vulnerable:5000/users/v1`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/_debug
  * Node Name: `http://vampi-vulnerable:5000/users/v1/_debug`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that the application/web server sets the Cross-Origin-Resource-Policy header appropriately, and that it sets the Cross-Origin-Resource-Policy header to 'same-origin' for all web pages.
'same-site' is considered as less secured and should be avoided.
If resources must be shared, set the header to 'cross-origin'.
If possible, ensure that the end user uses a standards-compliant and modern web browser that supports the Cross-Origin-Resource-Policy header (https://caniuse.com/mdn-http_headers_cross-origin-resource-policy).

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 14

#### Source ID: 3

### [ Server Leaks Version Information via "Server" HTTP Response Header Field ](https://www.zaproxy.org/docs/alerts/10036/)



##### Low (High)

### Description

The web/application server is leaking version information via the "Server" HTTP response header. Access to such information may facilitate attackers identifying other vulnerabilities your web/application server is subject to.

* URL: http://vampi-vulnerable:5000/users/v1/name1
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Werkzeug/2.2.3 Python/3.11.15`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/createdb
  * Node Name: `http://vampi-vulnerable:5000/createdb`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Werkzeug/2.2.3 Python/3.11.15`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1
  * Node Name: `http://vampi-vulnerable:5000/users/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Werkzeug/2.2.3 Python/3.11.15`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/_debug
  * Node Name: `http://vampi-vulnerable:5000/users/v1/_debug`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Werkzeug/2.2.3 Python/3.11.15`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/password
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/password ()({password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `Werkzeug/2.2.3 Python/3.11.15`
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that your web server, application server, load balancer, etc. is configured to suppress the "Server" header or provide generic details.

### Reference


* [ https://httpd.apache.org/docs/current/mod/core.html#servertokens ](https://httpd.apache.org/docs/current/mod/core.html#servertokens)
* [ https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10) ](https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10))
* [ https://www.troyhunt.com/shhh-dont-let-your-response-headers/ ](https://www.troyhunt.com/shhh-dont-let-your-response-headers/)


#### CWE Id: [ 497 ](https://cwe.mitre.org/data/definitions/497.html)


#### WASC Id: 13

#### Source ID: 3

### [ X-Content-Type-Options Header Missing ](https://www.zaproxy.org/docs/alerts/10021/)



##### Low (Medium)

### Description

The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. This allows older versions of Internet Explorer and Chrome to perform MIME-sniffing on the response body, potentially causing the response body to be interpreted and displayed as a content type other than the declared content type. Current (early 2014) and legacy versions of Firefox will use the declared content type (if one is set), rather than performing MIME-sniffing.

* URL: http://vampi-vulnerable:5000/
  * Node Name: `http://vampi-vulnerable:5000/`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://vampi-vulnerable:5000/createdb
  * Node Name: `http://vampi-vulnerable:5000/createdb`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://vampi-vulnerable:5000/users/v1
  * Node Name: `http://vampi-vulnerable:5000/users/v1`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://vampi-vulnerable:5000/users/v1/_debug
  * Node Name: `http://vampi-vulnerable:5000/users/v1/_debug`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`
* URL: http://vampi-vulnerable:5000/users/v1/name1
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1`
  * Method: `GET`
  * Parameter: `x-content-type-options`
  * Attack: ``
  * Evidence: ``
  * Other Info: `This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.
At "High" threshold this scan rule will not alert on client or server error responses.`

Instances: Systemic


### Solution

Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages.
If possible, ensure that the end user uses a standards-compliant and modern web browser that does not perform MIME-sniffing at all, or that can be directed by the web application/web server to not perform MIME-sniffing.

### Reference


* [ https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85) ](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85))
* [ https://owasp.org/www-community/Security_Headers ](https://owasp.org/www-community/Security_Headers)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 15

#### Source ID: 3

### [ A Client Error response code was returned by the server ](https://www.zaproxy.org/docs/alerts/100000/)



##### Informational (High)

### Description

A response code of 401 was returned by the server.
This may indicate that the application is failing to handle unexpected input correctly.
Raised by the 'Alert on HTTP Response Code Error' script

* URL: http://vampi-vulnerable:5000/users/v1/name1
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/8318238255916389399
  * Node Name: `http://vampi-vulnerable:5000/8318238255916389399`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/actuator/health
  * Node Name: `http://vampi-vulnerable:5000/actuator/health`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books
  * Node Name: `http://vampi-vulnerable:5000/books`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/
  * Node Name: `http://vampi-vulnerable:5000/books/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/4504347342135651508
  * Node Name: `http://vampi-vulnerable:5000/books/4504347342135651508`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/v1/
  * Node Name: `http://vampi-vulnerable:5000/books/v1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/v1/3092807581583194669
  * Node Name: `http://vampi-vulnerable:5000/books/v1/3092807581583194669`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/v1/bookTitle77
  * Node Name: `http://vampi-vulnerable:5000/books/v1/bookTitle77`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/v1/bookTitle77/
  * Node Name: `http://vampi-vulnerable:5000/books/v1/bookTitle77/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/computeMetadata/v1/
  * Node Name: `http://vampi-vulnerable:5000/computeMetadata/v1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/createdb/
  * Node Name: `http://vampi-vulnerable:5000/createdb/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/latest/meta-data/
  * Node Name: `http://vampi-vulnerable:5000/latest/meta-data/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/me
  * Node Name: `http://vampi-vulnerable:5000/me`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/me/
  * Node Name: `http://vampi-vulnerable:5000/me/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/metadata/instance
  * Node Name: `http://vampi-vulnerable:5000/metadata/instance`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/metadata/v1
  * Node Name: `http://vampi-vulnerable:5000/metadata/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/opc/v1/instance/
  * Node Name: `http://vampi-vulnerable:5000/opc/v1/instance/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/opc/v2/instance/
  * Node Name: `http://vampi-vulnerable:5000/opc/v2/instance/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/openstack/latest/meta_data.json
  * Node Name: `http://vampi-vulnerable:5000/openstack/latest/meta_data.json`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users
  * Node Name: `http://vampi-vulnerable:5000/users`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/
  * Node Name: `http://vampi-vulnerable:5000/users/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/4482928529727233047
  * Node Name: `http://vampi-vulnerable:5000/users/4482928529727233047`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/8677152340408231397
  * Node Name: `http://vampi-vulnerable:5000/users/v1/8677152340408231397`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/_debug/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/_debug/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/2312020811687195611
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/2312020811687195611`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/v1
  * Node Name: `http://vampi-vulnerable:5000/books/v1 ()({book_title,secret})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/v1/
  * Node Name: `http://vampi-vulnerable:5000/books/v1/ ()({book_title,secret})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/login/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/login/ ()({username,password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/register/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/register/ ()({username,password,email})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/email
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/email ()({email})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/email/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/email/ ()({email})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/password
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/password ()({password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/password/
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/password/ ()({password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``


Instances: 37

### Solution



### Reference



#### CWE Id: [ 388 ](https://cwe.mitre.org/data/definitions/388.html)


#### WASC Id: 20

#### Source ID: 4

### [ Authentication Request Identified ](https://www.zaproxy.org/docs/alerts/10111/)



##### Informational (High)

### Description

The given request has been identified as an authentication request. The 'Other Info' field contains a set of key=value lines which identify any relevant fields. If the request is in a context which has an Authentication Method set to "Auto-Detect" then this rule will change the authentication to match the request identified.

* URL: http://vampi-vulnerable:5000/users/v1/login
  * Node Name: `http://vampi-vulnerable:5000/users/v1/login ()({username,password})`
  * Method: `POST`
  * Parameter: `username`
  * Attack: ``
  * Evidence: `password`
  * Other Info: `userParam=username
userValue=name1
passwordParam=password`


Instances: 1

### Solution

This is an informational alert rather than a vulnerability and so there is nothing to fix.

### Reference


* [ https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-req-id/ ](https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-req-id/)



#### Source ID: 3

### [ Non-Storable Content ](https://www.zaproxy.org/docs/alerts/10049/)



##### Informational (Medium)

### Description

The response contents are not storable by caching components such as proxy servers. If the response does not contain sensitive, personal or user-specific information, it may benefit from being stored and cached, to improve performance.

* URL: http://vampi-vulnerable:5000/users/v1/name1
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `DELETE `
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/me
  * Node Name: `http://vampi-vulnerable:5000/me`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/books/v1
  * Node Name: `http://vampi-vulnerable:5000/books/v1 ()({book_title,secret})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/email
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/email ()({email})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `PUT `
  * Other Info: ``
* URL: http://vampi-vulnerable:5000/users/v1/name1/password
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1/password ()({password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `PUT `
  * Other Info: ``

Instances: Systemic


### Solution

The content may be marked as storable by ensuring that the following conditions are satisfied:
The request method must be understood by the cache and defined as being cacheable ("GET", "HEAD", and "POST" are currently defined as cacheable)
The response status code must be understood by the cache (one of the 1XX, 2XX, 3XX, 4XX, or 5XX response classes are generally understood)
The "no-store" cache directive must not appear in the request or response header fields
For caching by "shared" caches such as "proxy" caches, the "private" response directive must not appear in the response
For caching by "shared" caches such as "proxy" caches, the "Authorization" header field must not appear in the request, unless the response explicitly allows it (using one of the "must-revalidate", "public", or "s-maxage" Cache-Control response directives)
In addition to the conditions above, at least one of the following conditions must also be satisfied by the response:
It must contain an "Expires" header field
It must contain a "max-age" response directive
For "shared" caches such as "proxy" caches, it must contain a "s-maxage" response directive
It must contain a "Cache Control Extension" that allows it to be cached
It must have a status code that is defined as cacheable by default (200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501).

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc7234 ](https://datatracker.ietf.org/doc/html/rfc7234)
* [ https://datatracker.ietf.org/doc/html/rfc7231 ](https://datatracker.ietf.org/doc/html/rfc7231)
* [ https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html ](https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html)


#### CWE Id: [ 524 ](https://cwe.mitre.org/data/definitions/524.html)


#### WASC Id: 13

#### Source ID: 3

### [ Storable and Cacheable Content ](https://www.zaproxy.org/docs/alerts/10049/)



##### Informational (Medium)

### Description

The response contents are storable by caching components such as proxy servers, and may be retrieved directly from the cache, rather than from the origin server by the caching servers, in response to similar requests from other users. If the response data is sensitive, personal or user-specific, this may result in sensitive information being leaked. In some cases, this may even result in a user gaining complete control of the session of another user, depending on the configuration of the caching components in use in their environment. This is primarily an issue where "shared" caching servers such as "proxy" caches are configured on the local network. This configuration is typically found in corporate or educational environments, for instance.

* URL: http://vampi-vulnerable:5000/
  * Node Name: `http://vampi-vulnerable:5000/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://vampi-vulnerable:5000/createdb
  * Node Name: `http://vampi-vulnerable:5000/createdb`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://vampi-vulnerable:5000/users/v1
  * Node Name: `http://vampi-vulnerable:5000/users/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://vampi-vulnerable:5000/users/v1/_debug
  * Node Name: `http://vampi-vulnerable:5000/users/v1/_debug`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`
* URL: http://vampi-vulnerable:5000/users/v1/name1
  * Node Name: `http://vampi-vulnerable:5000/users/v1/name1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: ``
  * Other Info: `In the absence of an explicitly specified caching lifetime directive in the response, a liberal lifetime heuristic of 1 year was assumed. This is permitted by rfc7234.`

Instances: Systemic


### Solution

Validate that the response does not contain sensitive, personal or user-specific information. If it does, consider the use of the following HTTP response headers, to limit, or prevent the content being stored and retrieved from the cache by another user:
Cache-Control: no-cache, no-store, must-revalidate, private
Pragma: no-cache
Expires: 0
This configuration directs both HTTP 1.0 and HTTP 1.1 compliant caching servers to not store the response, and to not retrieve the response (without validation) from the cache, in response to a similar request.

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc7234 ](https://datatracker.ietf.org/doc/html/rfc7234)
* [ https://datatracker.ietf.org/doc/html/rfc7231 ](https://datatracker.ietf.org/doc/html/rfc7231)
* [ https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html ](https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html)


#### CWE Id: [ 524 ](https://cwe.mitre.org/data/definitions/524.html)


#### WASC Id: 13

#### Source ID: 3


