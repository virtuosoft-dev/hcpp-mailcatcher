<?php
/**
 * Unit tests for the pure helpers in mailcatcher.php. No root, no network.
 * Run: php tests/test-mailcatcher.php
 */
require_once __DIR__ . '/../mailcatcher.php';

$pass = 0; $fail = 0;
function ok( $cond, $name ) {
    global $pass, $fail;
    if ( $cond ) { $pass++; echo "ok   $name\n"; }
    else { $fail++; echo "FAIL $name\n"; }
}
function eq( $got, $want, $name ) { ok( $got === $want, $name . ( $got === $want ? '' : ' (got ' . var_export( $got, true ) . ')' ) ); }

// validators
ok( MailCatcher::valid_user( 'testuser' ), 'valid_user testuser' );
ok( ! MailCatcher::valid_user( '../x' ), 'valid_user rejects traversal' );
ok( ! MailCatcher::valid_user( '' ), 'valid_user rejects empty' );
ok( MailCatcher::valid_domain( 'cp200.dev.cc' ), 'valid_domain' );
ok( ! MailCatcher::valid_domain( 'bad domain' ), 'valid_domain rejects space' );
ok( MailCatcher::valid_token( str_repeat( 'a', 64 ) ), 'valid_token' );
ok( ! MailCatcher::valid_token( str_repeat( 'A', 64 ) ), 'valid_token rejects uppercase' );
ok( ! MailCatcher::valid_token( str_repeat( 'a', 63 ) ), 'valid_token rejects short' );
ok( MailCatcher::valid_session_id( 'abcdef123456' ), 'valid_session_id' );
ok( ! MailCatcher::valid_session_id( 'x/../../y' ), 'valid_session_id rejects slash' );
ok( MailCatcher::valid_token( MailCatcher::new_token() ), 'new_token format' );
ok( MailCatcher::new_token() !== MailCatcher::new_token(), 'new_token unique' );

// naming / urls
eq( MailCatcher::cookie_name( 'bob' ), 'mc_auth_bob', 'cookie_name' );
eq( MailCatcher::cookie_name( 'test.user-1' ), 'mc_auth_test_user_1', 'cookie_name sanitizes nginx variable unsafe chars' );
eq( MailCatcher::mailbox_path( 'bob' ), '/mailcatcher/bob/', 'mailbox_path' );
eq( MailCatcher::launcher_url( 'cp200.dev.cc', 'bob' ), 'https://cp200.dev.cc/mailcatcher/bob/', 'launcher_url' );
eq( MailCatcher::launch_href( 'abc', 'bob' ), '?p=mailcatcher_launch&token=abc&user=bob', 'launch_href carries the effective user' );
eq( MailCatcher::smtp_sock( 'bob' ), '/run/hcpp-mailcatcher/bob/smtp.sock', 'smtp_sock' );
eq( MailCatcher::unit_name( 'bob' ), 'hcpp-mailcatcher@bob.service', 'unit_name' );
eq( MailCatcher::data_dir( 'bob' ), '/home/bob/.local/share/mailcatcher', 'data_dir' );

// nginx include
$c = MailCatcher::include_conf( 'bob' );
ok( strpos( $c, "location = /mailcatcher/bob/__auth {\n    internal;" ) !== false, 'include: auth subrequest location' );
ok( strpos( $c, 'if ($cookie_mc_auth_bob ~ "^[a-f0-9]{64}$")' ) !== false, 'include: per-user cookie' );
ok( strpos( $c, 'if (-f /run/hcpp-mailcatcher/bob/$mc_tok) { return 200; }' ) !== false, 'include: token file check' );
ok( strpos( $c, "location = /mailcatcher/bob {\n    return 301 /mailcatcher/bob/;" ) !== false, 'include: slash redirect' );
ok( strpos( $c, "location ^~ /mailcatcher/bob/ {\n    auth_request /mailcatcher/bob/__auth;" ) !== false, 'include: gated prefix location' );
ok( strpos( $c, 'proxy_pass http://unix:/run/hcpp-mailcatcher/bob/http.sock;' ) !== false, 'include: unix upstream keeps the prefix' );
ok( strpos( $c, 'proxy_set_header Upgrade $http_upgrade;' ) !== false, 'include: websocket proxy' );
ok( strpos( $c, 'add_header Upgrade $http_upgrade always;' ) !== false, 'include: restores Upgrade header on 101' );
ok( strpos( $c, 'location / {' ) === false, 'include: never defines a root location' );
ok( strpos( $c, 'proxy_redirect' ) === false, 'include: no redirect rewriting needed (webroot preserves prefix)' );
$d = MailCatcher::denied_location();
ok( strpos( $d, 'location @mailcatcher_denied' ) !== false, 'denied location' );
eq( MailCatcher::tmpfiles_conf( 'bob' ), "d /run/hcpp-mailcatcher/bob 0750 bob www-data -\n", 'tmpfiles_conf' );

// session parsing/validation
$text = 'user|s:4:"bob";look|s:0:"";token|s:6:"csrf12";LAST_ACTIVITY|i:1000;INACTIVE_SESSION_TIMEOUT|i:60;';
$data = MailCatcher::parse_session( $text );
eq( $data['user'], 'bob', 'parse_session user' );
eq( $data['look'], '', 'parse_session look' );
eq( $data['token'], 'csrf12', 'parse_session token' );
ok( MailCatcher::session_valid( $data, 'bob', 1000 + 60 * 60 ), 'session_valid at timeout boundary' );
ok( ! MailCatcher::session_valid( $data, 'bob', 1001 + 60 * 60 ), 'session_valid expired' );
ok( ! MailCatcher::session_valid( $data, 'alice', 1000 ), 'session_valid rejects other user' );
$look = 'user|s:5:"admin";look|s:3:"bob";userContext|s:5:"admin";LAST_ACTIVITY|i:1000;INACTIVE_SESSION_TIMEOUT|i:60;';
$ldata = MailCatcher::parse_session( $look );
ok( MailCatcher::session_valid( $ldata, 'bob', 1000 ), 'session_valid accepts look user' );
ok( MailCatcher::session_valid( $ldata, 'admin', 1000 ), 'session_valid accepts real admin user' );
eq( $ldata['userContext'], 'admin', 'parse_session userContext' );
eq( MailCatcher::effective_user( $ldata ), 'bob', 'effective_user: admin look is the assumed user' );
$plain = MailCatcher::parse_session( 'user|s:5:"admin";look|s:3:"bob";userContext|s:4:"user";' );
eq( MailCatcher::effective_user( $plain ), 'admin', 'effective_user: look ignored outside admin context (Hestia rule)' );
$nolook = MailCatcher::parse_session( 'user|s:5:"admin";look|s:0:"";userContext|s:5:"admin";' );
eq( MailCatcher::effective_user( $nolook ), 'admin', 'effective_user: empty look is the real user' );

// relay yaml
eq( MailCatcher::yaml_quote( "it's" ), "'it''s'", 'yaml_quote escapes single quotes' );
$y = MailCatcher::relay_yaml( [
    'host' => 'smtp.example.com', 'port' => 587, 'encryption' => 'starttls', 'auth' => 'plain',
    'username' => 'u', 'password' => "p'w", 'override_from' => 'noreply@example.com',
    'subject_prefix' => '[DEV] ', 'allowed_recipients' => '@example\\.com$',
] );
ok( strpos( $y, "host: 'smtp.example.com'" ) !== false, 'relay_yaml host' );
ok( strpos( $y, "port: 587" ) !== false, 'relay_yaml port' );
ok( strpos( $y, "starttls: true" ) !== false, 'relay_yaml starttls' );
ok( strpos( $y, "tls: false" ) !== false, 'relay_yaml tls off' );
ok( strpos( $y, "auth: 'plain'" ) !== false, 'relay_yaml auth' );
ok( strpos( $y, "password: 'p''w'" ) !== false, 'relay_yaml password escaped' );
ok( strpos( $y, "override-from: 'noreply@example.com'" ) !== false, 'relay_yaml override-from' );
ok( strpos( $y, "subject-prefix: '[DEV] '" ) !== false, 'relay_yaml subject-prefix' );
ok( strpos( $y, "allowed-recipients: '@example\\.com$'" ) !== false, 'relay_yaml allowed-recipients' );
eq( MailCatcher::relay_yaml( [ 'host' => '' ] ), '', 'relay_yaml empty host -> empty' );
eq( MailCatcher::relay_yaml( [ 'host' => 'bad host' ] ), '', 'relay_yaml invalid host -> empty' );
$none = MailCatcher::relay_yaml( [ 'host' => 'h.example.com', 'auth' => 'none' ] );
ok( strpos( $none, 'username:' ) === false && strpos( $none, 'password:' ) === false, 'relay_yaml auth none omits credentials' );
$tls = MailCatcher::relay_yaml( [ 'host' => 'h.example.com', 'encryption' => 'tls' ] );
ok( strpos( $tls, "tls: true" ) !== false && strpos( $tls, "starttls: false" ) !== false, 'relay_yaml tls' );

echo "\n$pass passed, $fail failed\n";
exit( $fail === 0 ? 0 : 1 );
