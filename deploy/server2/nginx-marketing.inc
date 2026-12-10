# Include in the TLS server for novrsoc.com and www.novrsoc.com only.
# Install the public files from novrGitLab/novrsocwebsite under this root.
location = / {
    root /var/www/novrsoc-marketing/current;
    try_files /index.html =503;
}
location = /index.html { return 301 /; }
location ~ ^/(about|cert-csirt|cnii|contact|grc|integrations|platform|regulators|secops|solutions|ti|trust|vms)(?:\.html)?$ {
    root /var/www/novrsoc-marketing/current;
    try_files /$1.html =404;
}
location ^~ /assets/ {
    root /var/www/novrsoc-marketing/current;
    try_files $uri =404;
}
location ~ ^/(robots\.txt|sitemap\.xml|site\.webmanifest)$ {
    root /var/www/novrsoc-marketing/current;
    try_files $uri =404;
}

# Check a session at the sign-in entry. Directory listings and marketing
# assets never invoke the API. The app/API retain all authorization checks.
location = /login {
    auth_request /_novrsoc_entry_session;
    error_page 401 403 = @novrsoc_login_form;
    root /var/empty;
    try_files /__no_entry_file__ @novrsoc_signed_in;
}
location = /_novrsoc_entry_session {
    internal;
    proxy_pass http://127.0.0.1:8000/api/v1/auth/me;
    proxy_method GET;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $host;
    proxy_set_header Cookie $http_cookie;
    proxy_set_header Authorization "";
    proxy_set_header X-Org-Id "";
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
}
location @novrsoc_login_form {
    proxy_pass http://127.0.0.1:3210;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
}
location @novrsoc_signed_in {
    expires -1;
    return 302 /app;
}
