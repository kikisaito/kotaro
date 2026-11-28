# ZAP Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Informational | 3 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Medium | Exceeded High | https://nginx:8443 | Percentage of responses with status code 4xx | 99 % |
| Info | Informational | https://nginx:8443 | Percentage of endpoints with content type application/json | 100 % |
| Info | Informational | https://nginx:8443 | Percentage of endpoints with method DELETE | 4 % |
| Info | Informational | https://nginx:8443 | Percentage of endpoints with method GET | 73 % |
| Info | Informational | https://nginx:8443 | Percentage of endpoints with method POST | 13 % |
| Info | Informational | https://nginx:8443 | Percentage of endpoints with method PUT | 8 % |
| Info | Informational | https://nginx:8443 | Count of total endpoints | 45    |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| A Client Error response code was returned by the server | Informational | 56 |
| Authentication Request Identified | Informational | 1 |
| Non-Storable Content | Informational | Systemic |




## Alert Detail



### [ A Client Error response code was returned by the server ](https://www.zaproxy.org/docs/alerts/100000/)



##### Informational (High)

### Description

A response code of 404 was returned by the server.
This may indicate that the application is failing to handle unexpected input correctly.
Raised by the 'Alert on HTTP Response Code Error' script

* URL: https://nginx:8443/users/v1/name1
  * Node Name: `https://nginx:8443/users/v1/name1`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/
  * Node Name: `https://nginx:8443/users/v1/name1/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443
  * Node Name: `https://nginx:8443`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443
  * Node Name: `https://nginx:8443`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/
  * Node Name: `https://nginx:8443/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/
  * Node Name: `https://nginx:8443/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/9043320993436299435
  * Node Name: `https://nginx:8443/9043320993436299435`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/actuator/health
  * Node Name: `https://nginx:8443/actuator/health`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/books
  * Node Name: `https://nginx:8443/books`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/books
  * Node Name: `https://nginx:8443/books`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/books/
  * Node Name: `https://nginx:8443/books/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/books/8672082026392609111
  * Node Name: `https://nginx:8443/books/8672082026392609111`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/books/v1
  * Node Name: `https://nginx:8443/books/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/books/v1/
  * Node Name: `https://nginx:8443/books/v1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/books/v1/4897994215167789119
  * Node Name: `https://nginx:8443/books/v1/4897994215167789119`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/books/v1/bookTitle77
  * Node Name: `https://nginx:8443/books/v1/bookTitle77`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/books/v1/bookTitle77/
  * Node Name: `https://nginx:8443/books/v1/bookTitle77/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/computeMetadata/v1/
  * Node Name: `https://nginx:8443/computeMetadata/v1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/createdb
  * Node Name: `https://nginx:8443/createdb`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/createdb/
  * Node Name: `https://nginx:8443/createdb/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/latest/meta-data/
  * Node Name: `https://nginx:8443/latest/meta-data/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/me
  * Node Name: `https://nginx:8443/me`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/me/
  * Node Name: `https://nginx:8443/me/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/metadata/instance
  * Node Name: `https://nginx:8443/metadata/instance`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/metadata/v1
  * Node Name: `https://nginx:8443/metadata/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/opc/v1/instance/
  * Node Name: `https://nginx:8443/opc/v1/instance/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/opc/v2/instance/
  * Node Name: `https://nginx:8443/opc/v2/instance/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/opc/v2/instance/
  * Node Name: `https://nginx:8443/opc/v2/instance/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/openstack/latest/meta_data.json
  * Node Name: `https://nginx:8443/openstack/latest/meta_data.json`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users
  * Node Name: `https://nginx:8443/users`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/users
  * Node Name: `https://nginx:8443/users`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/
  * Node Name: `https://nginx:8443/users/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/5648218756738375034
  * Node Name: `https://nginx:8443/users/5648218756738375034`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/users/v1
  * Node Name: `https://nginx:8443/users/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/
  * Node Name: `https://nginx:8443/users/v1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/2822091351882138432
  * Node Name: `https://nginx:8443/users/v1/2822091351882138432`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/_debug
  * Node Name: `https://nginx:8443/users/v1/_debug`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/_debug/
  * Node Name: `https://nginx:8443/users/v1/_debug/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1
  * Node Name: `https://nginx:8443/users/v1/name1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/
  * Node Name: `https://nginx:8443/users/v1/name1/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/6092269739927649913
  * Node Name: `https://nginx:8443/users/v1/name1/6092269739927649913`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: https://nginx:8443/books/v1
  * Node Name: `https://nginx:8443/books/v1 ()({book_title,secret})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/books/v1
  * Node Name: `https://nginx:8443/books/v1 ()({book_title,secret})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/books/v1/
  * Node Name: `https://nginx:8443/books/v1/ ()({book_title,secret})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/login
  * Node Name: `https://nginx:8443/users/v1/login ()({username,password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/login/
  * Node Name: `https://nginx:8443/users/v1/login/ ()({username,password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/register
  * Node Name: `https://nginx:8443/users/v1/register ()({username,password,email})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `409`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/register
  * Node Name: `https://nginx:8443/users/v1/register ()({username,password,email})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `422`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/register
  * Node Name: `https://nginx:8443/users/v1/register ()({username,password,email})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/register/
  * Node Name: `https://nginx:8443/users/v1/register/ ()({username,password,email})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/email
  * Node Name: `https://nginx:8443/users/v1/name1/email ()({email})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/email
  * Node Name: `https://nginx:8443/users/v1/name1/email ()({email})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/email/
  * Node Name: `https://nginx:8443/users/v1/name1/email/ ()({email})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/password
  * Node Name: `https://nginx:8443/users/v1/name1/password ()({password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/password
  * Node Name: `https://nginx:8443/users/v1/name1/password ()({password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/password/
  * Node Name: `https://nginx:8443/users/v1/name1/password/ ()({password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `429`
  * Other Info: ``


Instances: 56

### Solution



### Reference



#### CWE Id: [ 388 ](https://cwe.mitre.org/data/definitions/388.html)


#### WASC Id: 20

#### Source ID: 4

### [ Authentication Request Identified ](https://www.zaproxy.org/docs/alerts/10111/)



##### Informational (High)

### Description

The given request has been identified as an authentication request. The 'Other Info' field contains a set of key=value lines which identify any relevant fields. If the request is in a context which has an Authentication Method set to "Auto-Detect" then this rule will change the authentication to match the request identified.

* URL: https://nginx:8443/users/v1/login
  * Node Name: `https://nginx:8443/users/v1/login ()({username,password})`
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

* URL: https://nginx:8443/books/v1
  * Node Name: `https://nginx:8443/books/v1`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://nginx:8443/createdb
  * Node Name: `https://nginx:8443/createdb`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://nginx:8443/me
  * Node Name: `https://nginx:8443/me`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/_debug
  * Node Name: `https://nginx:8443/users/v1/_debug`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://nginx:8443/users/v1/name1/email
  * Node Name: `https://nginx:8443/users/v1/name1/email ()({email})`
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


