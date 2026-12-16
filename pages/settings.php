<?php
/**
 * MailCatcher settings page (?p=mailcatcher).
 *
 * Users pick how captured mail is treated: keep it queued only (off), let them
 * release individual messages from the Mailpit UI (release), or auto-deliver
 * everything through the admin-configured SMTP server (all). Hestia admins
 * also configure that relay SMTP server here.
 */

if ( ! defined( 'HESTIA_CMD' ) && ! isset( $hcpp ) ) {
    http_response_code( 403 );
    exit;
}

global $hcpp;
$mc = $hcpp->mailcatcher;

$actual = isset( $_SESSION['user'] ) ? (string) $_SESSION['user'] : '';
if ( ! preg_match( '/^[a-zA-Z][a-zA-Z0-9._-]{0,31}$/', $actual ) ) $actual = '';
$acting = $actual;
if ( ! empty( $_SESSION['look'] ) && ( ( $_SESSION['userContext'] ?? '' ) === 'admin' ) ) {
    $acting = (string) $_SESSION['look'];
}
if ( ! preg_match( '/^[a-zA-Z][a-zA-Z0-9._-]{0,31}$/', $acting ) ) $acting = '';
$sid = session_id();
$is_admin = false;
if ( $actual !== '' ) {
    $u = $hcpp->run( "v-list-user $actual json" );
    $is_admin = is_array( $u ) && isset( $u[ $actual ] ) && ( $u[ $actual ]['ROLE'] ?? '' ) === 'admin';
}

$notice = '';
$error = '';
$token = isset( $_SESSION['token'] ) ? (string) $_SESSION['token'] : '';

if ( $_SERVER['REQUEST_METHOD'] === 'POST' && isset( $_POST['action'] ) ) {
    if ( $token === '' || ! isset( $_POST['token'] ) || ! hash_equals( $token, (string) $_POST['token'] ) ) {
        $error = 'Invalid request token; please reload the page and try again.';
    } else {
        $action = (string) $_POST['action'];
        $raw = '';
        if ( $action === 'relay_mode' ) {
            $mode = (string) ( $_POST['mode'] ?? 'off' );
            if ( ! in_array( $mode, [ 'off', 'release', 'all' ], true ) ) $mode = 'off';
            $raw = $hcpp->run( 'v-invoke-plugin mailcatcher_relay_mode ' . escapeshellarg( $sid ) . ' ' . escapeshellarg( $mode ) );
        } elseif ( $action === 'relay_config' && $is_admin ) {
            $cfg = [
                'host' => trim( (string) ( $_POST['host'] ?? '' ) ),
                'port' => (int) ( $_POST['port'] ?? 587 ),
                'encryption' => (string) ( $_POST['encryption'] ?? 'starttls' ),
                'insecure' => ! empty( $_POST['insecure'] ),
                'auth' => (string) ( $_POST['auth'] ?? 'plain' ),
                'username' => trim( (string) ( $_POST['username'] ?? '' ) ),
                'password' => (string) ( $_POST['password'] ?? '' ),
                'override_from' => trim( (string) ( $_POST['override_from'] ?? '' ) ),
                'subject_prefix' => trim( (string) ( $_POST['subject_prefix'] ?? '' ) ),
                'allowed_recipients' => trim( (string) ( $_POST['allowed_recipients'] ?? '' ) ),
                'blocked_recipients' => trim( (string) ( $_POST['blocked_recipients'] ?? '' ) ),
            ];
            $b64 = base64_encode( json_encode( $cfg ) );
            $raw = $hcpp->run( 'v-invoke-plugin mailcatcher_relay_config ' . escapeshellarg( $sid ) . ' ' . escapeshellarg( $b64 ) );
        }
        if ( $raw !== '' ) {
            if ( preg_match( '/\{"ok":.*?\}(?=\s*$|\s*<!--)/s', (string) $raw, $m ) ) $raw = $m[0];
            $decoded = json_decode( trim( (string) $raw ), true );
            if ( is_array( $decoded ) && ! empty( $decoded['ok'] ) ) $notice = 'Settings saved.';
            else $error = is_array( $decoded ) && ! empty( $decoded['error'] ) ? (string) $decoded['error'] : 'Unable to save settings.';
        }
    }
}

$mode = $mc->relay_mode( $acting );
$cfg = $mc->relay_config();
$state = $mc->get_state( $acting );
$panel = (string) ( $state['panel'] ?? '' );
$mailbox_url = $panel !== '' ? 'https://' . $panel . '/mailcatcher/' . $acting . '/' : '';

function mc_h( $s ) {
    return htmlspecialchars( (string) $s, ENT_QUOTES, 'UTF-8' );
}
?>
<!-- Begin toolbar -->
<div class="toolbar">
    <div class="toolbar-inner">
        <div class="toolbar-buttons">
            <a class="button button-secondary button-back" href="<?= $is_admin ? '/list/server/' : '/list/web/' ?>">
                <i class="fas fa-arrow-left icon-blue"></i>Back
            </a>
            <a class="button button-secondary" href="?p=mailcatcher">
                <i class="fas fa-rotate-right icon-green"></i>Refresh
            </a>
            <a class="button button-secondary" href="?p=mailcatcher_launch&token=<?= mc_h( rawurlencode( $token ) ) ?>" target="_blank" rel="noopener">
                <i class="fas fa-envelope icon-blue"></i>Open Mailbox
            </a>
        </div>
    </div>
</div>
<!-- End toolbar -->

<div class="container">
    <?php if ( $notice !== '' ) { ?>
        <div class="inline-alert inline-alert-success u-mb20"><?= mc_h( $notice ) ?></div>
    <?php } ?>
    <?php if ( $error !== '' ) { ?>
        <div class="inline-alert inline-alert-danger u-mb20"><?= mc_h( $error ) ?></div>
    <?php } ?>

    <div class="card u-mb20">
        <div class="card-header"><h2 class="card-title">Mailbox for <?= mc_h( $acting ) ?></h2></div>
        <div class="card-content">
            <p class="u-mb10">Captured outgoing mail for your websites is collected in one mailbox for your HestiaCP user.</p>
            <?php if ( $mailbox_url !== '' ) { ?>
                <p><a href="<?= mc_h( $mailbox_url ) ?>" target="_blank" rel="noopener"><?= mc_h( $mailbox_url ) ?></a></p>
            <?php } ?>
            <p class="u-text-gray">Open it with the <b>Mail Catcher</b> button on the Websites page (or the Open Mailbox button above); access is tied to your HestiaCP login.</p>
        </div>
    </div>

    <?php if ( $is_admin && $actual === $acting ) { ?>
    <div class="card u-mb20">
        <div class="card-header"><h2 class="card-title">User mailboxes</h2></div>
        <div class="card-content">
            <p class="u-mb10">Every HestiaCP user has a private mailbox. Open one below (as admin you can view any of them).</p>
            <div class="u-table-wrapper">
                <table class="u-table">
                    <thead>
                        <tr><th>User</th><th>Mailbox</th></tr>
                    </thead>
                    <tbody>
                    <?php
                    $users = $hcpp->run( 'v-list-users json' );
                    if ( is_array( $users ) ) {
                        $names = array_keys( $users );
                        sort( $names );
                        foreach ( $names as $uname ) {
                            if ( ! preg_match( '/^[a-zA-Z][a-zA-Z0-9._-]{0,31}$/', $uname ) ) continue;
                            $open = '?p=mailcatcher_launch&token=' . rawurlencode( $token ) . '&user=' . rawurlencode( $uname );
                            ?>
                            <tr>
                                <td><?= mc_h( $uname ) ?></td>
                                <td><a class="button button-secondary button-small" href="<?= mc_h( $open ) ?>" target="_blank" rel="noopener"><i class="fas fa-envelope icon-blue"></i>Open mailbox</a></td>
                            </tr>
                            <?php
                        }
                    }
                    ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <?php } ?>

    <div class="card u-mb20">
        <div class="card-header"><h2 class="card-title">Real delivery</h2></div>
        <div class="card-content">
            <form method="post" action="?p=mailcatcher">
                <input type="hidden" name="token" value="<?= mc_h( $token ) ?>">
                <input type="hidden" name="action" value="relay_mode">
                <div class="form-group">
                    <label for="mc-mode">Captured mail handling</label>
                    <select class="form-select" id="mc-mode" name="mode">
                        <option value="off"<?php if ( $mode === 'off' ) echo ' selected'; ?>>Keep queued only (no real delivery)</option>
                        <option value="release"<?php if ( $mode === 'release' ) echo ' selected'; ?>>Allow releasing messages from the mailbox UI</option>
                        <option value="all"<?php if ( $mode === 'all' ) echo ' selected'; ?>>Automatically deliver every message</option>
                    </select>
                </div>
                <?php if ( empty( $cfg['host'] ) ) { ?>
                    <p class="u-text-gray u-mb10">An administrator must configure the relay SMTP server before real delivery can be enabled.</p>
                <?php } else { ?>
                    <p class="u-text-gray u-mb10">Relay server: <?= mc_h( $cfg['host'] ) ?>:<?= (int) ( $cfg['port'] ?? 587 ) ?></p>
                <?php } ?>
                <button class="button button-primary" type="submit">Save</button>
            </form>
        </div>
    </div>

    <?php if ( $is_admin ) { ?>
    <div class="card u-mb20">
        <div class="card-header"><h2 class="card-title">Relay SMTP server (admin)</h2></div>
        <div class="card-content">
            <form method="post" action="?p=mailcatcher">
                <input type="hidden" name="token" value="<?= mc_h( $token ) ?>">
                <input type="hidden" name="action" value="relay_config">
                <div class="form-group">
                    <label for="mc-host">Host</label>
                    <input class="form-control" id="mc-host" type="text" name="host" value="<?= mc_h( $cfg['host'] ?? '' ) ?>" placeholder="smtp.example.com">
                </div>
                <div class="form-group">
                    <label for="mc-port">Port</label>
                    <input class="form-control" id="mc-port" type="number" name="port" value="<?= (int) ( $cfg['port'] ?? 587 ) ?>" min="1" max="65535">
                </div>
                <div class="form-group">
                    <label for="mc-enc">Encryption</label>
                    <select class="form-select" id="mc-enc" name="encryption">
                        <?php foreach ( [ 'starttls' => 'STARTTLS', 'tls' => 'TLS/SSL', 'none' => 'None' ] as $k => $v ) { ?>
                            <option value="<?= mc_h( $k ) ?>"<?php if ( ( $cfg['encryption'] ?? 'starttls' ) === $k ) echo ' selected'; ?>><?= mc_h( $v ) ?></option>
                        <?php } ?>
                    </select>
                </div>
                <div class="form-group">
                    <label for="mc-auth">Authentication</label>
                    <select class="form-select" id="mc-auth" name="auth">
                        <?php foreach ( [ 'plain' => 'PLAIN', 'login' => 'LOGIN', 'cram-md5' => 'CRAM-MD5', 'none' => 'None' ] as $k => $v ) { ?>
                            <option value="<?= mc_h( $k ) ?>"<?php if ( ( $cfg['auth'] ?? 'plain' ) === $k ) echo ' selected'; ?>><?= mc_h( $v ) ?></option>
                        <?php } ?>
                    </select>
                </div>
                <div class="form-group">
                    <label for="mc-user">Username</label>
                    <input class="form-control" id="mc-user" type="text" name="username" value="<?= mc_h( $cfg['username'] ?? '' ) ?>" autocomplete="off">
                </div>
                <div class="form-group">
                    <label for="mc-pass">Password</label>
                    <input class="form-control" id="mc-pass" type="password" name="password" value="" autocomplete="new-password" placeholder="<?= ! empty( $cfg['password'] ) ? 'stored; leave blank to keep' : '' ?>">
                </div>
                <div class="form-group">
                    <label for="mc-from">Override From (optional)</label>
                    <input class="form-control" id="mc-from" type="text" name="override_from" value="<?= mc_h( $cfg['override_from'] ?? '' ) ?>" placeholder="noreply@example.com">
                </div>
                <div class="form-group">
                    <label for="mc-prefix">Subject prefix (optional)</label>
                    <input class="form-control" id="mc-prefix" type="text" name="subject_prefix" value="<?= mc_h( $cfg['subject_prefix'] ?? '' ) ?>" placeholder="[DEV] ">
                </div>
                <div class="form-group">
                    <label for="mc-allow">Allowed recipients regex (optional)</label>
                    <input class="form-control" id="mc-allow" type="text" name="allowed_recipients" value="<?= mc_h( $cfg['allowed_recipients'] ?? '' ) ?>" placeholder="'@example\\.com$'">
                </div>
                <div class="form-group">
                    <label for="mc-block">Blocked recipients regex (optional)</label>
                    <input class="form-control" id="mc-block" type="text" name="blocked_recipients" value="<?= mc_h( $cfg['blocked_recipients'] ?? '' ) ?>" placeholder="'@gmail\\.com$'">
                </div>
                <div class="form-group">
                    <label class="form-check">
                        <input type="checkbox" name="insecure" value="1"<?php if ( ! empty( $cfg['insecure'] ) ) echo ' checked'; ?>>
                        <span>Do not verify the relay TLS certificate</span>
                    </label>
                </div>
                <button class="button button-primary" type="submit">Save relay server</button>
            </form>
        </div>
    </div>
    <?php } ?>
</div>
