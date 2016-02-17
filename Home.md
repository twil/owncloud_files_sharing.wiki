ownCloud config
===============

```php
$CONFIG = array (
  ...
  'memcache.local' => '\OC\Memcache\Memcached',
  'memcache.distributed' => '\OC\Memcache\Memcached',
  'memcached_servers' => array(
    array('localhost', 11211),
  ),

  'html_preview_salt' => 'secret salt',
  'html_preview_prefix' => 'http://not-the-same-as-owncloud-domain',
  'html_preview_domain' => 'not-the-same-as-owncloud-domain',
  ...
);
```

nginx config
============

Needed modules:
* ngx_http_secure_link_module
* ngx_http_perl_module

```nginx
perl_require URI.pm;
perl_require URI/QueryParam.pm;
perl_require URI/Escape.pm;
perl_require Digest/MD5.pm;
perl_require Cache/Memcached.pm;
perl_require File/Basename.pm;

# Check Referer for a secret URL 
perl_set $secure_referer_ok '
sub {
    my $r = shift;

    my $host = $r->header_in("Host");
    if($host ne "not-the-same-as-owncloud-domain") {
        return ""; 
    }   

    my $referer = $r->header_in("Referer");
    if(!$referer) {
        return ""; 
    }   

    my $requested_uri = URI->new($r->uri);
    my $requested_path = URI::Escape::uri_unescape($requested_uri->path);

    my $uri = URI->new($referer);
    my $md5 = $uri->query_param("md5");
    my $expires = $uri->query_param("expires");
    my $path = URI::Escape::uri_unescape($uri->path);

    # check that requested file is in the same dir as Referer
    my ($f_name, $base_dir, $suffix) = File::Basename::fileparse($path);
    if(index($requested_path, $base_dir) != 0) {
        return ""; 
    }   

    my $secret_salt = "secret salt";

    # get files secret salt - needed to turn access on and off 
    my $memd = new Cache::Memcached {
        "servers" => ["127.0.0.1:11211"],
        "debug" => 0,
    };
    my $pathhash = Digest::MD5::md5_hex($path);
    my $file_secret_salt = $memd->get("filesalt_$pathhash");
    if(!$secret_salt) {
        return ""; 
    }   

    my $ctx = Digest::MD5->new;
    $ctx->add("$expires$path$file_secret_salt$secret_salt");
    my $md5_calculated = $ctx->b64digest;
    $md5_calculated =~ s/\+/-/g;
    $md5_calculated =~ s#/#_#g;
    $md5_calculated =~ s/=//g;

    my $res = $md5 eq $md5_calculated ? "ok" : "";
    return $res;
}
';


# Set $file_secret_salt variable based on a path
perl_set $file_secret_salt '
sub {
    my $r = shift;

    my $host = $r->header_in("Host");
    if($host ne "not-the-same-as-owncloud-domain") {
        return "";
    }

    my $uri = URI->new($r->uri);
    my $path = URI::Escape::uri_unescape($uri->path);

    my $memd = new Cache::Memcached {
        "servers" => ["127.0.0.1:11211"],
        "debug" => 0,
    };
    my $pathhash = Digest::MD5::md5_hex($path);
    my $secret_salt = $memd->get("filesalt_$pathhash");
    if(!$secret_salt) {
        $secret_salt = "";
    }
    return $secret_salt;
}
';


# html-preview on a different domain!
server {
        listen 80;

        root /var/owncloud_data;

        index index.html index.htm;

        server_name not-the-same-as-owncloud-domain;

        client_max_body_size 10G;
        gzip off;

        location = /favicon.ico {
                allow all;
                access_log off;
        }

        location / {
                deny all;
        }

        location ~ /.*/files/ {
                set $secret_salt "secret salt";

                secure_link $arg_md5,$arg_expires;
                secure_link_md5 "$secure_link_expires$uri$file_secret_salt$secret_salt";

                if ($secure_referer_ok = "ok") {
                        break;
                }

                if ($secure_link = "") {
                        return 403;
                }

                if ($secure_link = "0") {
                        return 410;
                }
        }

        # deny access to .htaccess files, if Apache's document root
        # concurs with nginx's one
        #
        location ~ /\.ht {
                deny all;
        }
}
```




`