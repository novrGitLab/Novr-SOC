# The public pages and their assets use the web app's normal location /.
location = /index.html { return 301 /$is_args$args; }
location ~ ^/(about|cert-csirt|cnii|contact|grc|integrations|platform|privacy|regulators|secops|solutions|terms|ti|trust|vms)\.html$ {
    return 301 /$1$is_args$args;
}

location = /public/lookup {
    limit_req zone=novrsoc_public_lookup burst=5 nodelay;
    limit_req_status 429;
    client_max_body_size 4k;
    proxy_pass http://127.0.0.1:3210;
    proxy_set_header Host $host;
    proxy_set_header Cookie "";
    proxy_set_header Authorization "";
    proxy_set_header X-Org-Id "";
}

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
