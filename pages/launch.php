<?php
/**
 * Launcher page (?p=mailcatcher_launch&token=<csrf>&domain=<site>).
 *
 * Pluginable includes the panel's main.php first, so the Hestia session is
 * already validated here. The root side validates the session id, checks that
 * the target mailbox belongs to this user (or that an admin is opening a
 * domain owner's mailbox), provisions the mailbox, mints a token bound to
 * this Hestia session and answers with the mailbox URL and the gate cookie
 * to set. The page is on the same host as the mailbox (the panel's own web
 * domain), so it sets the cookie itself and redirects straight into
 * /mailcatcher/<user>/.
 */

if ( ! defined( 'HESTIA_CMD' ) && ! isset( $hcpp ) ) {
    http_response_code( 403 );
    exit;
}

global $hcpp;
$sid = session_id();
$domain = isset( $_GET['domain'] ) ? (string) $_GET['domain'] : '';
$domain = preg_replace( '/[^a-zA-Z0-9.-]/', '', $domain );
$host = isset( $_SERVER['HTTP_HOST'] ) ? preg_replace( '/:\d+$/', '', (string) $_SERVER['HTTP_HOST'] ) : '';
$host = preg_replace( '/[^a-zA-Z0-9.-]/', '', $host );
$req_user = isset( $_GET['user'] ) ? preg_replace( '/[^a-zA-Z0-9._-]/', '', (string) $_GET['user'] ) : '';

$res = null;
if ( $sid !== '' ) {
    $raw = $hcpp->run( 'v-invoke-plugin mailcatcher_launch '
        . escapeshellarg( $sid ) . ' '
        . escapeshellarg( $domain ) . ' '
        . escapeshellarg( $host ) . ' '
        . escapeshellarg( $req_user ) );
    if ( preg_match( '/\{"ok":.*?\}(?=\s*$|\s*<!--)/s', (string) $raw, $m ) ) $raw = $m[0];
    $decoded = json_decode( trim( (string) $raw ), true );
    if ( is_array( $decoded ) ) $res = $decoded;
}

if ( is_array( $res ) && ! empty( $res['ok'] ) && ! empty( $res['url'] ) ) {
    if ( ! headers_sent() ) {
        setcookie( $res['cookie_name'], $res['cookie_value'], [
            'expires' => 0,
            'path' => $res['cookie_path'],
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ] );
        header( 'Location: ' . $res['url'], true, 302 );
        exit;
    }
    echo '<p><a href="' . htmlspecialchars( $res['url'], ENT_QUOTES, 'UTF-8' ) . '">Open MailCatcher</a></p>';
    exit;
}

$error = is_array( $res ) && ! empty( $res['error'] ) ? (string) $res['error'] : 'Unable to open the MailCatcher mailbox.';
$error = htmlspecialchars( $error, ENT_QUOTES, 'UTF-8' );

echo '<div class="webpage-content u-mb20">'
    . '<div class="row"><div class="col-md-8">'
    . '<h1 class="u-mb10">MailCatcher</h1>'
    . '<div class="inline-alert inline-alert-danger u-mb20">' . $error . '</div>'
    . '<p><a class="button button-secondary" href="/list/web/">Back to Websites</a></p>'
    . '</div></div></div>';
