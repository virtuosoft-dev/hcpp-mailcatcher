<?php
/**
 * MailCatcher - simulated outgoing mail for each HestiaCP user.
 *
 * Pluginable 2.x plugin. Every Hestia user gets a private Mailpit instance,
 * reachable over unix sockets, with its own SQLite mailbox under the user's
 * home directory. Mail is captured by swapping /usr/sbin/sendmail for a thin
 * wrapper (PHP mail(), NodeBB's sendmail fallback, Flarum, cron jobs) and by
 * a small root SMTP router on localhost:25 + a unix socket. The router
 * identifies the submitting process by kernel credentials (SO_PEERCRED on
 * unix sockets, /proc socket ownership on loopback TCP), so applications need
 * no MailCatcher-specific credentials or configuration.
 *
 * The Mailpit web UI is served under the Hestia panel's own web domain
 * (https://<panel>/mailcatcher/<user>/). nginx locations written into that
 * domain's include file gate every request on a cookie backed by root-owned
 * token files in /run/hcpp-mailcatcher/<user>, minted from a live Hestia
 * session, so users only ever see their own mailbox.
 *
 * @license GPL-3.0
 * @link https://github.com/virtuosoft-dev/hcpp-mailcatcher
 */

if ( ! class_exists( 'MailCatcher' ) ) {
    class MailCatcher {

        const RUN_DIR   = '/run/hcpp-mailcatcher';
        const STATE_DIR = '/usr/local/hestia/data/hcpp/mailcatcher';
        const OPT_DIR   = '/opt/hcpp-mailcatcher';
        const TMPFILES  = '/usr/lib/tmpfiles.d';
        const MAILBOX_PATH = '/mailcatcher/';
        const PROXY_SOCK = '/run/hcpp-mailcatcher/proxy.sock';

        public function __construct() {
            global $hcpp;
            $hcpp->mailcatcher = $this;
            $hcpp->add_action( 'hcpp_invoke_plugin', [ $this, 'hcpp_invoke_plugin' ] );
            $hcpp->add_action( 'hcpp_list_web_xpath', [ $this, 'hcpp_list_web_xpath' ] );
            $hcpp->add_action( 'hcpp_edit_server_xpath', [ $this, 'hcpp_edit_server_xpath' ] );
            $hcpp->add_action( 'v_log_user_logout', [ $this, 'v_log_user_logout' ] );
            $hcpp->add_action( 'v_update_sys_rrd', [ $this, 'v_update_sys_rrd' ] );
            $hcpp->add_action( 'v_suspend_user', [ $this, 'v_suspend_user' ] );
            $hcpp->add_action( 'v_unsuspend_user', [ $this, 'v_unsuspend_user' ] );
            $hcpp->add_action( 'v_delete_user', [ $this, 'v_delete_user' ] );
            $hcpp->add_action( 'hcpp_plugin_disabled', [ $this, 'hcpp_plugin_disabled' ] );
            $hcpp->add_action( 'hcpp_plugin_enabled', [ $this, 'hcpp_plugin_enabled' ] );
            $hcpp->add_action( 'hcpp_rebooted', [ $this, 'hcpp_rebooted' ] );
            $hcpp->add_custom_page( 'mailcatcher_launch', __DIR__ . '/pages/launch.php' );
            $hcpp->add_custom_page( 'mailcatcher', __DIR__ . '/pages/settings.php' );
        }

        // *********************************************************************
        // * Pure helpers (unit tested, no side effects)
        // *********************************************************************

        public static function valid_user( $user ) {
            return is_string( $user ) && preg_match( '/^[a-zA-Z][a-zA-Z0-9._-]{0,31}$/', $user ) === 1;
        }

        public static function valid_domain( $domain ) {
            if ( ! is_string( $domain ) ) return false;
            $domain = strtolower( trim( $domain ) );
            if ( strlen( $domain ) < 4 || strlen( $domain ) > 253 ) return false;
            return preg_match( '/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $domain ) === 1;
        }

        public static function valid_token( $token ) {
            return is_string( $token ) && preg_match( '/^[a-f0-9]{64}$/', $token ) === 1;
        }

        public static function valid_session_id( $sid ) {
            return is_string( $sid ) && preg_match( '/^[a-zA-Z0-9,-]{8,128}$/', $sid ) === 1;
        }

        public static function new_token() {
            return bin2hex( random_bytes( 32 ) );
        }

        public static function cookie_name( $user ) {
            return 'mc_auth_' . preg_replace( '/[^a-zA-Z0-9]/', '_', (string) $user );
        }

        public static function mailbox_path( $user ) {
            return self::MAILBOX_PATH . $user . '/';
        }

        public static function launcher_url( $panel, $user ) {
            return 'https://' . $panel . self::mailbox_path( $user );
        }

        /**
         * Link for the Mail Catcher button. It carries the effective Hestia user
         * (including the user an admin is assuming via Hestia's "look" mode), so
         * the launcher opens that mailbox even when the session file read on the
         * root side has no "look" at the moment of the click. The root side still
         * requires an admin session to open any mailbox other than the account
         * that is logged in.
         */
        public static function launch_href( $token, $user ) {
            return '?p=mailcatcher_launch&token=' . rawurlencode( (string) $token )
                . '&user=' . rawurlencode( (string) $user );
        }

        public static function smtp_sock( $user ) {
            return self::RUN_DIR . '/' . $user . '/smtp.sock';
        }

        public static function http_sock( $user ) {
            return self::RUN_DIR . '/' . $user . '/http.sock';
        }

        public static function unit_name( $user ) {
            return 'hcpp-mailcatcher@' . $user . '.service';
        }

        public static function data_dir( $user ) {
            return '/home/' . $user . '/.local/share/mailcatcher';
        }

        /**
         * nginx locations for one user, placed inside the panel domain's server
         * block through its nginx.conf_mailcatcher / nginx.ssl.conf_mailcatcher
         * include. Mailpit runs with --webroot /mailcatcher/<user>, so the
         * prefix is preserved on the proxy_pass.
         */
        public static function include_conf( $user ) {
            $dir = self::RUN_DIR . '/' . $user;
            $path = self::MAILBOX_PATH . $user;
            $cookie = self::cookie_name( $user );
            $c  = "# hcpp-mailcatcher: $user\n";
            $c .= "location = $path/__auth {\n";
            $c .= "    internal;\n";
            $c .= "    auth_request off;\n";
            $c .= "    open_file_cache off;\n";
            $c .= "    set \$mc_tok \"\";\n";
            $c .= "    if (\$cookie_$cookie ~ \"^[a-f0-9]{64}\$\") { set \$mc_tok \$cookie_$cookie; }\n";
            $c .= "    if (\$mc_tok = \"\") { return 403; }\n";
            $c .= "    if (-f $dir/\$mc_tok) { return 200; }\n";
            $c .= "    return 403;\n";
            $c .= "}\n";
            $c .= "location = $path {\n";
            $c .= "    return 301 $path/;\n";
            $c .= "}\n";
            $c .= "location ^~ $path/ {\n";
            $c .= "    auth_request $path/__auth;\n";
            $c .= "    error_page 403 = @mailcatcher_denied;\n";
            $c .= "    proxy_pass http://unix:$dir/http.sock;\n";
            $c .= "    proxy_http_version 1.1;\n";
            $c .= "    proxy_set_header Host \$host;\n";
            $c .= "    proxy_set_header Upgrade \$http_upgrade;\n";
            $c .= "    proxy_set_header Connection \"upgrade\";\n";
            // Hestia's web templates set proxy_hide_header Upgrade, which strips the
            // Upgrade header from the upstream 101 response; put it back for websockets.
            $c .= "    add_header Upgrade \$http_upgrade always;\n";
            $c .= "    proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;\n";
            $c .= "    proxy_set_header X-Forwarded-Proto \$scheme;\n";
            $c .= "    proxy_buffering off;\n";
            $c .= "    proxy_read_timeout 86400s;\n";
            $c .= "    proxy_send_timeout 86400s;\n";
            $c .= "    client_max_body_size 64m;\n";
            $c .= "}\n";
            return $c;
        }

        public static function denied_location() {
            return "location @mailcatcher_denied {\n"
                . "    return 403 \"<!doctype html><title>MailCatcher</title><p>Open MailCatcher from the HestiaCP Websites page.</p>\";\n"
                . "}\n";
        }

        public static function tmpfiles_conf( $user ) {
            return 'd ' . self::RUN_DIR . "/$user 0750 $user www-data -\n";
        }

        public static function session_str( $text, $key ) {
            if ( ! is_string( $text ) ) return null;
            $re = '/(?:^|;)' . preg_quote( $key, '/' ) . '\|s:\d+:"((?:[^"\\\\]|\\\\.)*)";/';
            if ( preg_match( $re, $text, $m ) ) return stripslashes( $m[1] );
            return null;
        }

        public static function session_int( $text, $key ) {
            if ( ! is_string( $text ) ) return null;
            $re = '/(?:^|;)' . preg_quote( $key, '/' ) . '\|i:(-?\d+);/';
            if ( preg_match( $re, $text, $m ) ) return (int) $m[1];
            return null;
        }

        public static function parse_session( $text ) {
            $out = [];
            foreach ( [ 'user', 'look', 'token', 'userContext' ] as $k ) {
                $v = self::session_str( $text, $k );
                if ( $v !== null ) $out[ $k ] = $v;
            }
            $v = self::session_int( $text, 'LAST_ACTIVITY' );
            if ( $v !== null ) $out['LAST_ACTIVITY'] = $v;
            $v = self::session_int( $text, 'INACTIVE_SESSION_TIMEOUT' );
            if ( $v === null ) {
                $s = self::session_str( $text, 'INACTIVE_SESSION_TIMEOUT' );
                if ( $s !== null && ctype_digit( $s ) ) $v = (int) $s;
            }
            if ( $v !== null ) $out['INACTIVE_SESSION_TIMEOUT'] = $v;
            return $out;
        }

        /**
         * Hestia's effective user for a request/session: an admin impersonating
         * another account ("Log in as", $_SESSION['look']) acts as that user,
         * but ONLY when the session's userContext is "admin" (the exact rule
         * Hestia uses in inc/main.php and login/index.php).
         */
        public static function effective_user( $data ) {
            if ( ! is_array( $data ) ) return '';
            $user = isset( $data['user'] ) ? (string) $data['user'] : '';
            $look = isset( $data['look'] ) ? (string) $data['look'] : '';
            $ctx = isset( $data['userContext'] ) ? (string) $data['userContext'] : '';
            if ( $ctx === 'admin' && $look !== '' && self::valid_user( $look ) ) return $look;
            return $user;
        }

        public static function session_valid( $data, $user, $now ) {
            if ( ! is_array( $data ) ) return false;
            $su = isset( $data['user'] ) ? (string) $data['user'] : '';
            $look = isset( $data['look'] ) ? (string) $data['look'] : '';
            if ( $su !== $user && $look !== $user ) return false;
            $last = isset( $data['LAST_ACTIVITY'] ) ? (int) $data['LAST_ACTIVITY'] : 0;
            $tmo  = isset( $data['INACTIVE_SESSION_TIMEOUT'] ) ? (int) $data['INACTIVE_SESSION_TIMEOUT'] : 0;
            if ( $last <= 0 || $tmo <= 0 ) return false;
            return ( $last + $tmo * 60 ) >= $now;
        }

        /**
         * Hestia's php-fpm overrides session.save_path to /usr/local/hestia/data/sessions
         * (php.ini says /tmp); accept either.
         */
        public static function session_path( $sid ) {
            foreach ( [ '/usr/local/hestia/data/sessions/sess_', '/tmp/sess_' ] as $prefix ) {
                if ( is_file( $prefix . $sid ) ) return $prefix . $sid;
            }
            return '/usr/local/hestia/data/sessions/sess_' . $sid;
        }

        public static function yaml_quote( $value ) {
            return "'" . str_replace( "'", "''", (string) $value ) . "'";
        }

        /**
         * Build the Mailpit --smtp-relay-config YAML from the stored admin config.
         * Returns '' when there is no usable host.
         */
        public static function relay_yaml( $cfg ) {
            if ( ! is_array( $cfg ) ) return '';
            $host = trim( (string) ( $cfg['host'] ?? '' ) );
            if ( $host === '' || ! preg_match( '/^[a-zA-Z0-9._:-]+$/', $host ) ) return '';
            $port = (int) ( $cfg['port'] ?? 587 );
            if ( $port < 1 || $port > 65535 ) $port = 587;
            $enc = (string) ( $cfg['encryption'] ?? 'starttls' );
            $starttls = ( $enc === 'starttls' ) ? 'true' : 'false';
            $tls = ( $enc === 'tls' ) ? 'true' : 'false';
            $auth = (string) ( $cfg['auth'] ?? 'plain' );
            if ( ! in_array( $auth, [ 'none', 'plain', 'login', 'cram-md5' ], true ) ) $auth = 'plain';
            $y  = 'host: ' . self::yaml_quote( $host ) . "\n";
            $y .= 'port: ' . $port . "\n";
            $y .= 'starttls: ' . $starttls . "\n";
            $y .= 'tls: ' . $tls . "\n";
            $y .= 'allow-insecure: ' . ( ! empty( $cfg['insecure'] ) ? 'true' : 'false' ) . "\n";
            $y .= 'auth: ' . self::yaml_quote( $auth ) . "\n";
            if ( $auth !== 'none' ) {
                $y .= 'username: ' . self::yaml_quote( $cfg['username'] ?? '' ) . "\n";
                if ( $auth !== 'cram-md5' ) $y .= 'password: ' . self::yaml_quote( $cfg['password'] ?? '' ) . "\n";
                if ( ! empty( $cfg['secret'] ) ) $y .= 'secret: ' . self::yaml_quote( $cfg['secret'] ) . "\n";
            }
            foreach ( [ 'override-from' => 'override_from', 'subject-prefix' => 'subject_prefix', 'allowed-recipients' => 'allowed_recipients', 'blocked-recipients' => 'blocked_recipients', 'return-path' => 'return_path' ] as $yk => $ck ) {
                $v = (string) ( $cfg[ $ck ] ?? '' );
                if ( $yk !== 'subject-prefix' ) $v = trim( $v );
                if ( $v !== '' ) $y .= $yk . ': ' . self::yaml_quote( $v ) . "\n";
            }
            return $y;
        }

        // *********************************************************************
        // * Root side (v-invoke-plugin)
        // *********************************************************************

        public function hcpp_invoke_plugin( $args ) {
            $action = $args[0] ?? '';
            if ( strpos( $action, 'mailcatcher_' ) !== 0 ) return $args;
            $reply = [ 'ok' => false, 'error' => 'unknown action' ];
            switch ( $action ) {
                case 'mailcatcher_launch':
                    $reply = $this->launch( $args[1] ?? '', $args[2] ?? '', $args[3] ?? '', $args[4] ?? '' );
                    break;
                case 'mailcatcher_provision':
                    $r = $this->provision( $args[1] ?? '' );
                    $reply = $r === true ? [ 'ok' => true ] : [ 'ok' => false, 'error' => (string) $r ];
                    break;
                case 'mailcatcher_provision_all':
                    $reply = $this->provision_all();
                    break;
                case 'mailcatcher_status':
                    $reply = $this->status( $args[1] ?? '' );
                    break;
                case 'mailcatcher_relay_mode':
                    $reply = $this->invoke_relay_mode( $args[1] ?? '', $args[2] ?? '' );
                    break;
                case 'mailcatcher_relay_config':
                    $reply = $this->invoke_relay_config( $args[1] ?? '', $args[2] ?? '' );
                    break;
            }
            echo json_encode( $reply );
            return $args;
        }

        private function hc( $cmd ) {
            // bin_actions=1 makes Hestia's local.conf skip pluginable hooks.
            return shell_exec( 'bin_actions=1 /usr/local/hestia/bin/' . $cmd . ' 2>&1' );
        }

        private function user_info( $user ) {
            global $hcpp;
            if ( ! self::valid_user( $user ) ) return null;
            $r = $hcpp->run( "v-list-user $user json" );
            if ( ! is_array( $r ) || ! isset( $r[ $user ] ) ) return null;
            return $r[ $user ];
        }

        private function is_admin( $user ) {
            $u = $this->user_info( $user );
            return is_array( $u ) && ( $u['ROLE'] ?? '' ) === 'admin';
        }

        private function admin_user() {
            global $hcpp;
            $users = $hcpp->run( 'v-list-users json' );
            if ( is_array( $users ) ) {
                foreach ( $users as $n => $u ) {
                    if ( ( $u['ROLE'] ?? '' ) === 'admin' ) return $n;
                }
            }
            return 'admin';
        }

        private function notify( $msg ) {
            shell_exec( '/usr/local/hestia/bin/v-add-user-notification ' . escapeshellarg( $this->admin_user() ) . ' "MailCatcher" ' . escapeshellarg( $msg ) . ' 2>&1' );
        }

        public function get_state( $user ) {
            $file = self::STATE_DIR . '/' . $user . '.json';
            if ( ! is_file( $file ) ) return [];
            $s = json_decode( (string) @file_get_contents( $file ), true );
            return is_array( $s ) ? $s : [];
        }

        private function save_state( $user, $state ) {
            if ( ! is_dir( self::STATE_DIR ) ) @mkdir( self::STATE_DIR, 0700, true );
            $file = self::STATE_DIR . '/' . $user . '.json';
            file_put_contents( $file, json_encode( $state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );
            @chmod( $file, 0600 );
            @chown( $file, 'root' );
            @chgrp( $file, 'root' );
        }

        private function read_panels() {
            $f = self::STATE_DIR . '/panels.json';
            if ( ! is_file( $f ) ) return [];
            $d = json_decode( (string) @file_get_contents( $f ), true );
            return is_array( $d ) ? $d : [];
        }

        private function write_panels( $panels ) {
            if ( ! is_dir( self::STATE_DIR ) ) @mkdir( self::STATE_DIR, 0700, true );
            file_put_contents( self::STATE_DIR . '/panels.json', json_encode( $panels ) . "\n" );
            @chmod( self::STATE_DIR . '/panels.json', 0600 );
        }

        /**
         * Which Hestia web domain is the control panel reached at? Try the host
         * the request came in on, then the machine's FQDN. Returns [domain, owner].
         */
        private function find_panel_domain( $host = '' ) {
            $cands = [];
            $h = strtolower( trim( (string) $host ) );
            if ( $h !== '' && self::valid_domain( $h ) ) $cands[] = $h;
            $fqdn = strtolower( trim( (string) shell_exec( 'hostname -f 2>/dev/null' ) ) );
            if ( self::valid_domain( $fqdn ) ) $cands[] = $fqdn;
            foreach ( array_unique( $cands ) as $c ) {
                $owner = trim( (string) $this->hc( 'v-search-domain-owner ' . escapeshellarg( $c ) . ' web' ) );
                if ( self::valid_user( $owner ) && is_dir( "/home/$owner/conf/web/$c" ) ) {
                    return [ $c, $owner ];
                }
            }
            return null;
        }

        private function nginx_reload() {
            global $hcpp;
            exec( '/usr/sbin/nginx -t 2>&1', $out, $rc );
            if ( $rc !== 0 ) {
                $hcpp->log( 'MailCatcher: nginx -t failed: ' . implode( ' ', $out ) );
                return false;
            }
            shell_exec( 'systemctl reload nginx 2>&1' );
            return true;
        }

        /**
         * Rewrite every panel domain's include file from the per-user state
         * files, and drop include files of panel domains that are no longer used.
         */
        private function write_includes() {
            $groups = [];
            foreach ( (array) glob( self::STATE_DIR . '/*.json' ) as $f ) {
                $user = basename( $f, '.json' );
                if ( ! self::valid_user( $user ) ) continue;
                $s = $this->get_state( $user );
                if ( empty( $s['panel'] ) || ! self::valid_domain( $s['panel'] ) ) continue;
                $panel = $s['panel'];
                if ( ! isset( $groups[ $panel ] ) ) $groups[ $panel ] = [ 'owner' => (string) ( $s['owner'] ?? '' ), 'users' => [] ];
                $groups[ $panel ]['users'][] = $user;
            }
            $panels = [];
            $changed = false;
            foreach ( $groups as $domain => $g ) {
                $owner = $g['owner'];
                if ( ! self::valid_user( $owner ) || ! is_dir( "/home/$owner/conf/web/$domain" ) ) continue;
                sort( $g['users'] );
                $conf = "# begin hcpp-mailcatcher - generated; do not edit\n";
                foreach ( $g['users'] as $u ) $conf .= self::include_conf( $u ) . "\n";
                $conf .= self::denied_location();
                $conf .= "# end hcpp-mailcatcher\n";
                foreach ( [ 'nginx.conf_mailcatcher', 'nginx.ssl.conf_mailcatcher' ] as $name ) {
                    $file = "/home/$owner/conf/web/$domain/$name";
                    $old = is_file( $file ) ? (string) @file_get_contents( $file ) : null;
                    if ( $old === $conf ) continue;
                    file_put_contents( $file, $conf );
                    @chmod( $file, 0644 );
                    @chown( $file, $owner );
                    @chgrp( $file, $owner );
                    $changed = true;
                }
                $panels[ $domain ] = $owner;
            }
            foreach ( $this->read_panels() as $domain => $owner ) {
                if ( isset( $panels[ $domain ] ) ) continue;
                if ( ! self::valid_domain( $domain ) || ! self::valid_user( $owner ) ) continue;
                foreach ( [ 'nginx.conf_mailcatcher', 'nginx.ssl.conf_mailcatcher' ] as $name ) {
                    $file = "/home/$owner/conf/web/$domain/$name";
                    if ( is_file( $file ) ) { @unlink( $file ); $changed = true; }
                }
            }
            $this->write_panels( $panels );
            if ( $changed ) $this->nginx_reload();
            return $changed;
        }

        private function ensure_user_dirs( $user ) {
            $data = self::data_dir( $user );
            foreach ( [ "/home/$user/.local", "/home/$user/.local/share" ] as $parent ) {
                if ( ! is_dir( $parent ) ) {
                    @mkdir( $parent, 0755, true );
                    @chown( $parent, $user );
                    @chgrp( $parent, $user );
                    @chmod( $parent, 0755 );
                }
            }
            if ( ! is_dir( $data ) ) {
                @mkdir( $data, 0700, true );
                @chown( $data, $user );
                @chgrp( $data, $user );
                @chmod( $data, 0700 );
            }
            $dir = self::RUN_DIR . '/' . $user;
            if ( ! is_dir( self::RUN_DIR ) ) {
                @mkdir( self::RUN_DIR, 0755, true );
                @chmod( self::RUN_DIR, 0755 );
            }
            if ( ! is_dir( $dir ) ) {
                @mkdir( $dir, 0750, false );
            }
            @chown( $dir, $user );
            @chgrp( $dir, 'www-data' );
            @chmod( $dir, 0750 );
            $tf = self::TMPFILES . "/hcpp-mailcatcher-$user.conf";
            $tfc = self::tmpfiles_conf( $user );
            if ( ! is_file( $tf ) || (string) @file_get_contents( $tf ) !== $tfc ) {
                file_put_contents( $tf, $tfc );
                @chmod( $tf, 0644 );
            }
            return true;
        }

        private function start_unit( $user ) {
            shell_exec( 'systemctl enable ' . escapeshellarg( self::unit_name( $user ) ) . ' >/dev/null 2>&1' );
            shell_exec( 'systemctl start ' . escapeshellarg( self::unit_name( $user ) ) . ' >/dev/null 2>&1' );
        }

        private function stop_unit( $user ) {
            shell_exec( 'systemctl stop ' . escapeshellarg( self::unit_name( $user ) ) . ' >/dev/null 2>&1' );
        }

        private function unit_active( $user ) {
            exec( 'systemctl is-active --quiet ' . escapeshellarg( self::unit_name( $user ) ), $o, $rc );
            return $rc === 0;
        }

        /**
         * Provision a user: mailbox dirs, systemd unit, tmpfiles, panel include.
         * Returns true or an error string.
         */
        public function provision( $user, $host = '' ) {
            if ( ! self::valid_user( $user ) ) return 'invalid user';
            $u = $this->user_info( $user );
            if ( $u === null ) return 'unknown user';
            $panel = $this->find_panel_domain( $host );
            if ( $panel === null ) return 'the Hestia panel host is not a Hestia web domain (no mailbox location to add)';

            $this->save_state( $user, [ 'panel' => $panel[0], 'owner' => $panel[1] ] );
            $this->ensure_user_dirs( $user );
            if ( ( $u['SUSPENDED'] ?? 'no' ) === 'yes' ) {
                $this->stop_unit( $user );
            } else {
                $this->start_unit( $user );
            }
            $this->apply_relay( $user );
            $this->write_includes();
            return true;
        }

        public function provision_all() {
            global $hcpp;
            $users = $hcpp->run( 'v-list-users json' );
            $out = [];
            if ( ! is_array( $users ) ) return [ 'ok' => false, 'error' => 'cannot list users' ];
            foreach ( $users as $name => $u ) {
                $r = $this->provision( $name );
                $out[ $name ] = $r === true ? 'ok' : $r;
            }
            return [ 'ok' => true, 'users' => $out ];
        }

        private function token_files( $user ) {
            $files = [];
            foreach ( (array) glob( self::RUN_DIR . '/' . $user . '/*' ) as $f ) {
                $b = basename( $f );
                if ( self::valid_token( $b ) && is_file( $f ) ) $files[] = $f;
            }
            return $files;
        }

        private function add_token( $user, $sid, $session_user ) {
            $this->ensure_user_dirs( $user );
            $token = self::new_token();
            $file = self::RUN_DIR . '/' . $user . '/' . $token;
            $data = self::parse_session( (string) @file_get_contents( self::session_path( $sid ) ) );
            $csrf = isset( $data['token'] ) ? (string) $data['token'] : '';
            file_put_contents( $file, $sid . "\n" . $session_user . "\n" . $csrf . "\n" );
            @chmod( $file, 0644 );
            @chown( $file, 'root' );
            @chgrp( $file, 'root' );
            return $token;
        }

        public function revoke_tokens( $user, $sid = null ) {
            $left = 0;
            foreach ( $this->token_files( $user ) as $f ) {
                if ( $sid !== null ) {
                    $lines = explode( "\n", (string) @file_get_contents( $f ) );
                    if ( ( $lines[0] ?? '' ) !== $sid ) { $left++; continue; }
                }
                @unlink( $f );
            }
            return $left;
        }

        // *********************************************************************
        // * Relay (real delivery)
        // *********************************************************************

        public function relay_config() {
            $f = self::STATE_DIR . '/relay.json';
            if ( ! is_file( $f ) ) return [];
            $d = json_decode( (string) @file_get_contents( $f ), true );
            return is_array( $d ) ? $d : [];
        }

        public function save_relay_config( $cfg ) {
            if ( ! is_dir( self::STATE_DIR ) ) @mkdir( self::STATE_DIR, 0700, true );
            $f = self::STATE_DIR . '/relay.json';
            file_put_contents( $f, json_encode( $cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );
            @chmod( $f, 0600 );
            @chown( $f, 'root' );
        }

        public function relay_mode( $user ) {
            $f = self::STATE_DIR . '/relay/' . $user . '.json';
            if ( ! is_file( $f ) ) return 'off';
            $d = json_decode( (string) @file_get_contents( $f ), true );
            $m = is_array( $d ) ? (string) ( $d['mode'] ?? 'off' ) : 'off';
            return in_array( $m, [ 'off', 'release', 'all' ], true ) ? $m : 'off';
        }

        public function set_relay_mode( $user, $mode ) {
            if ( ! self::valid_user( $user ) ) return false;
            if ( ! in_array( $mode, [ 'off', 'release', 'all' ], true ) ) return false;
            if ( ! is_dir( self::STATE_DIR . '/relay' ) ) @mkdir( self::STATE_DIR . '/relay', 0700, true );
            $f = self::STATE_DIR . '/relay/' . $user . '.json';
            file_put_contents( $f, json_encode( [ 'mode' => $mode ] ) . "\n" );
            @chmod( $f, 0600 );
            $this->apply_relay( $user );
            return true;
        }

        /**
         * Write (or remove) the per-user Mailpit relay config and restart the
         * user's Mailpit instance so it picks the change up.
         */
        public function apply_relay( $user ) {
            if ( ! self::valid_user( $user ) ) return;
            $data = self::data_dir( $user );
            if ( ! is_dir( $data ) ) return;
            $mode = $this->relay_mode( $user );
            $cfg = $this->relay_config();
            $yml = self::relay_yaml( $cfg );
            $yfile = '/etc/hcpp-mailcatcher/relay/' . $user . '.yml';
            $old_yfile = $data . '/relay.yml';
            $afile = $data . '/relay-all';
            if ( is_file( $old_yfile ) ) @unlink( $old_yfile );
            if ( $mode !== 'off' && $yml !== '' ) {
                $rdir = '/etc/hcpp-mailcatcher/relay';
                if ( ! is_dir( '/etc/hcpp-mailcatcher' ) ) @mkdir( '/etc/hcpp-mailcatcher', 0755, true );
                if ( ! is_dir( $rdir ) ) @mkdir( $rdir, 0750, true );
                file_put_contents( $yfile, $yml );
                @chown( $yfile, 'root' );
                @chgrp( $yfile, 'mailcatcher' );
                @chmod( $yfile, 0640 );
                if ( ! is_dir( $rdir ) ) { @mkdir( $rdir, 0750, true ); }
                @chown( $rdir, 'root' );
                @chgrp( $rdir, 'mailcatcher' );
                @chmod( $rdir, 0750 );
                if ( $mode === 'all' ) {
                    file_put_contents( $afile, "1\n" );
                } elseif ( is_file( $afile ) ) {
                    @unlink( $afile );
                }
                if ( is_file( $afile ) ) { @chown( $afile, $user ); @chgrp( $afile, $user ); @chmod( $afile, 0640 ); }
            } else {
                if ( is_file( $yfile ) ) @unlink( $yfile );
                if ( is_file( $afile ) ) @unlink( $afile );
            }
            if ( $this->unit_active( $user ) ) {
                shell_exec( 'systemctl restart ' . escapeshellarg( self::unit_name( $user ) ) . ' >/dev/null 2>&1' );
            }
        }

        private function invoke_relay_mode( $sid, $mode ) {
            if ( ! self::valid_session_id( $sid ) ) return [ 'ok' => false, 'error' => 'invalid session' ];
            $data = self::parse_session( (string) @file_get_contents( self::session_path( $sid ) ) );
            $actual = (string) ( $data['user'] ?? '' );
            $acting = self::effective_user( $data );
            $ctx_admin = ( ( $data['userContext'] ?? '' ) === 'admin' );
            if ( ! self::valid_user( $actual ) || ! self::valid_user( $acting ) ) return [ 'ok' => false, 'error' => 'invalid session' ];
            if ( ! self::session_valid( $data, $actual, time() ) || ! self::session_valid( $data, $acting, time() ) ) {
                return [ 'ok' => false, 'error' => 'session expired' ];
            }
            if ( $acting !== $actual && ! ( $ctx_admin && $this->is_admin( $actual ) ) ) return [ 'ok' => false, 'error' => 'forbidden' ];
            if ( ! in_array( $mode, [ 'off', 'release', 'all' ], true ) ) return [ 'ok' => false, 'error' => 'invalid mode' ];
            if ( $mode !== 'off' ) {
                $rcfg = $this->relay_config();
                if ( empty( $rcfg['host'] ) ) {
                    return [ 'ok' => false, 'error' => 'the admin has not configured a relay SMTP server yet' ];
                }
            }
            $this->set_relay_mode( $acting, $mode );
            return [ 'ok' => true, 'user' => $acting, 'mode' => $mode ];
        }

        private function invoke_relay_config( $sid, $b64 ) {
            if ( ! self::valid_session_id( $sid ) ) return [ 'ok' => false, 'error' => 'invalid session' ];
            $data = self::parse_session( (string) @file_get_contents( self::session_path( $sid ) ) );
            $actual = (string) ( $data['user'] ?? '' );
            if ( ! self::valid_user( $actual ) ) return [ 'ok' => false, 'error' => 'invalid session' ];
            if ( ! self::session_valid( $data, $actual, time() ) ) return [ 'ok' => false, 'error' => 'session expired' ];
            if ( ( $data['userContext'] ?? '' ) !== 'admin' || ! $this->is_admin( $actual ) ) return [ 'ok' => false, 'error' => 'admin only' ];
            $json = base64_decode( (string) $b64, true );
            $in = json_decode( (string) $json, true );
            if ( ! is_array( $in ) ) return [ 'ok' => false, 'error' => 'invalid config' ];
            $old = $this->relay_config();
            $cfg = [
                'host' => trim( (string) ( $in['host'] ?? '' ) ),
                'port' => max( 1, min( 65535, (int) ( $in['port'] ?? 587 ) ) ),
                'encryption' => in_array( ( $in['encryption'] ?? '' ), [ 'none', 'starttls', 'tls' ], true ) ? $in['encryption'] : 'starttls',
                'insecure' => ! empty( $in['insecure'] ),
                'auth' => in_array( ( $in['auth'] ?? '' ), [ 'none', 'plain', 'login', 'cram-md5' ], true ) ? $in['auth'] : 'plain',
                'username' => trim( (string) ( $in['username'] ?? '' ) ),
                'password' => isset( $in['password'] ) && $in['password'] !== '' ? (string) $in['password'] : (string) ( $old['password'] ?? '' ),
                'override_from' => trim( (string) ( $in['override_from'] ?? '' ) ),
                'subject_prefix' => trim( (string) ( $in['subject_prefix'] ?? '' ) ),
                'allowed_recipients' => trim( (string) ( $in['allowed_recipients'] ?? '' ) ),
                'blocked_recipients' => trim( (string) ( $in['blocked_recipients'] ?? '' ) ),
            ];
            if ( $cfg['host'] !== '' && ! preg_match( '/^[a-zA-Z0-9._:-]+$/', $cfg['host'] ) ) {
                return [ 'ok' => false, 'error' => 'invalid relay host' ];
            }
            $this->save_relay_config( $cfg );
            foreach ( (array) glob( self::STATE_DIR . '/*.json' ) as $f ) {
                $u = basename( $f, '.json' );
                if ( in_array( $u, [ 'panels', 'relay' ], true ) ) continue;
                if ( self::valid_user( $u ) && is_dir( '/home/' . $u ) ) $this->apply_relay( $u );
            }
            return [ 'ok' => true ];
        }

        // *********************************************************************
        // * Launch (mint a mailbox token for a live Hestia session)
        // *********************************************************************

        public function launch( $sid, $domain = '', $host = '', $requested = '' ) {
            if ( ! self::valid_session_id( $sid ) ) return [ 'ok' => false, 'error' => 'invalid session' ];
            $spath = self::session_path( $sid );
            $text = @file_get_contents( $spath );
            if ( $text === false ) return [ 'ok' => false, 'error' => 'invalid session' ];
            $data = self::parse_session( $text );
            $actual = (string) ( $data['user'] ?? '' );
            $acting = self::effective_user( $data );
            $ctx_admin = ( ( $data['userContext'] ?? '' ) === 'admin' );
            if ( ! self::valid_user( $actual ) || ! self::valid_user( $acting ) ) {
                return [ 'ok' => false, 'error' => 'invalid session' ];
            }
            if ( ! self::session_valid( $data, $actual, time() ) || ! self::session_valid( $data, $acting, time() ) ) {
                return [ 'ok' => false, 'error' => 'session expired' ];
            }
            $admin = $ctx_admin && $this->is_admin( $actual );
            if ( $acting !== $actual && ! $admin ) return [ 'ok' => false, 'error' => 'forbidden' ];

            $target = $acting;
            if ( self::valid_user( $requested ) && $requested !== $acting ) {
                // Explicit mailbox choice (the admin's user list on ?p=mailcatcher).
                if ( ! $admin ) return [ 'ok' => false, 'error' => 'forbidden' ];
                if ( $this->user_info( $requested ) === null ) return [ 'ok' => false, 'error' => 'unknown user' ];
                $target = $requested;
            } elseif ( $admin && self::valid_domain( $domain ) ) {
                $owner = trim( (string) $this->hc( 'v-search-domain-owner ' . escapeshellarg( $domain ) . ' web' ) );
                if ( self::valid_user( $owner ) ) $target = $owner;
            }

            $p = $this->provision( $target, $host );
            if ( $p !== true ) return [ 'ok' => false, 'error' => (string) $p ];
            $state = $this->get_state( $target );
            $panel = (string) ( $state['panel'] ?? '' );
            if ( ! self::valid_domain( $panel ) ) return [ 'ok' => false, 'error' => 'no panel domain' ];

            $token = $this->add_token( $target, $sid, $actual );
            return [
                'ok' => true,
                'url' => self::launcher_url( $panel, $target ),
                'cookie_name' => self::cookie_name( $target ),
                'cookie_value' => $token,
                'cookie_path' => self::mailbox_path( $target ),
            ];
        }

        public function status( $user ) {
            $state = $this->get_state( $user );
            return [
                'ok' => true,
                'panel' => $state['panel'] ?? '',
                'url' => ! empty( $state['panel'] ) ? self::launcher_url( $state['panel'], $user ) : '',
                'active' => $this->unit_active( $user ),
                'relay' => $this->relay_mode( $user ),
                'tokens' => count( $this->token_files( $user ) ),
            ];
        }

        // *********************************************************************
        // * Hestia lifecycle hooks
        // *********************************************************************

        public function v_log_user_logout( $args ) {
            global $hcpp;
            $user = $args[0] ?? '';
            $sid = $args[1] ?? '';
            if ( ! self::valid_user( $user ) ) return $args;
            // $sid is the Hestia CSRF session token (what v-log-user-logout is given);
            // a PHP session id is accepted as well.
            foreach ( glob( self::RUN_DIR . '/*', GLOB_ONLYDIR ) ?: [] as $dir ) {
                $u = basename( $dir );
                if ( ! self::valid_user( $u ) ) continue;
                foreach ( $this->token_files( $u ) as $f ) {
                    $lines = explode( "\n", (string) @file_get_contents( $f ) );
                    $match_sid = ( ( $lines[0] ?? '' ) === $sid );
                    $match_csrf = ( $sid !== '' && ( $lines[2] ?? '' ) === $sid );
                    if ( $match_sid || $match_csrf ) @unlink( $f );
                }
            }
            return $args;
        }

        public function v_update_sys_rrd( $args ) {
            $this->sweep();
            return $args;
        }

        public function v_suspend_user( $args ) {
            $user = $args[0] ?? '';
            if ( ! self::valid_user( $user ) ) return $args;
            $this->stop_unit( $user );
            $this->revoke_tokens( $user );
            return $args;
        }

        public function v_unsuspend_user( $args ) {
            $user = $args[0] ?? '';
            if ( ! self::valid_user( $user ) ) return $args;
            if ( is_dir( self::data_dir( $user ) ) ) {
                $this->ensure_user_dirs( $user );
                $this->start_unit( $user );
            }
            return $args;
        }

        public function v_delete_user( $args ) {
            $user = $args[0] ?? '';
            if ( ! self::valid_user( $user ) ) return $args;
            shell_exec( 'systemctl disable --now ' . escapeshellarg( self::unit_name( $user ) ) . ' >/dev/null 2>&1' );
            @unlink( self::TMPFILES . "/hcpp-mailcatcher-$user.conf" );
            @unlink( self::STATE_DIR . "/$user.json" );
            @unlink( self::STATE_DIR . "/relay/$user.json" );
            @unlink( '/etc/hcpp-mailcatcher/relay/' . $user . '.yml' );
            shell_exec( 'rm -rf ' . escapeshellarg( self::RUN_DIR . "/$user" ) );
            $this->write_includes();
            return $args;
        }

        public function hcpp_plugin_disabled( $plugin ) {
            if ( $plugin !== 'mailcatcher' ) return $plugin;
            shell_exec( 'systemctl disable --now hcpp-mailcatcher-proxy.service >/dev/null 2>&1' );
            foreach ( (array) glob( self::STATE_DIR . '/*.json' ) as $f ) {
                $u = basename( $f, '.json' );
                if ( in_array( $u, [ 'panels', 'relay' ], true ) ) continue;
                if ( ! self::valid_user( $u ) ) continue;
                $this->stop_unit( $u );
                $this->revoke_tokens( $u );
            }
            $changed = false;
            foreach ( $this->read_panels() as $domain => $owner ) {
                if ( ! self::valid_domain( $domain ) || ! self::valid_user( $owner ) ) continue;
                foreach ( [ 'nginx.conf_mailcatcher', 'nginx.ssl.conf_mailcatcher' ] as $name ) {
                    $p = "/home/$owner/conf/web/$domain/$name";
                    if ( is_file( $p ) ) { @unlink( $p ); $changed = true; }
                }
            }
            $this->write_panels( [] );
            if ( $changed ) $this->nginx_reload();
            return $plugin;
        }

        public function hcpp_plugin_enabled( $plugin ) {
            if ( $plugin !== 'mailcatcher' ) return $plugin;
            shell_exec( 'systemctl enable --now hcpp-mailcatcher-proxy.service >/dev/null 2>&1' );
            return $plugin;
        }

        public function hcpp_rebooted( $args = null ) {
            return $args;
        }

        /**
         * Every 5 minutes: drop tokens whose Hestia session is gone or expired,
         * stop mailboxes of suspended/deleted users.
         */
        public function sweep() {
            global $hcpp;
            foreach ( (array) glob( self::RUN_DIR . '/*', GLOB_ONLYDIR ) as $dir ) {
                $user = basename( $dir );
                if ( ! self::valid_user( $user ) ) continue;
                $u = $this->user_info( $user );
                if ( $u === null || ( $u['SUSPENDED'] ?? 'no' ) === 'yes' ) {
                    $this->stop_unit( $user );
                    $this->revoke_tokens( $user );
                    continue;
                }
                foreach ( $this->token_files( $user ) as $f ) {
                    $lines = explode( "\n", (string) @file_get_contents( $f ) );
                    $sid = $lines[0] ?? '';
                    $suser = $lines[1] ?? $user;
                    if ( ! self::valid_session_id( $sid ) || ! self::valid_user( $suser ) ) { @unlink( $f ); continue; }
                    $text = @file_get_contents( self::session_path( $sid ) );
                    if ( $text === false ) { @unlink( $f ); continue; }
                    $data = self::parse_session( $text );
                    if ( ! self::session_valid( $data, $suser, time() ) ) { @unlink( $f ); continue; }
                }
            }
        }

        // *********************************************************************
        // * Control panel UI
        // *********************************************************************

        private function panel_context() {
            $user = isset( $_SESSION['user'] ) ? (string) $_SESSION['user'] : '';
            // Same rule as Hestia's inc/main.php: "look" is the assumed user
            // only for an admin-context session.
            if ( ! empty( $_SESSION['look'] ) && ( ( $_SESSION['userContext'] ?? '' ) === 'admin' ) ) {
                $user = (string) $_SESSION['look'];
            }
            if ( ! self::valid_user( $user ) ) return null;
            return $user;
        }

        /**
         * One button next to the NodeApps button on the Websites page. The
         * mailbox is per Hestia user, so there is no per-row icon.
         */
        public function hcpp_list_web_xpath( $xpath ) {
            $user = $this->panel_context();
            if ( $user === null ) return $xpath;
            $anchor = $xpath->query( "//a[@href='?p=nodeapp']" )->item( 0 );
            if ( ! $anchor ) {
                $anchor = $xpath->query( "//a[@href='/add/web/']" )->item( 0 );
            }
            if ( ! $anchor ) return $xpath;
            $doc = $xpath->document;
            // Always launches the mail viewer for the effective user (the
            // logged-in account, or the user being assumed via Hestia's
            // "Log in as" mode). Admin settings live in Server > Configure.
            $a = $doc->createElement( 'a' );
            $a->setAttribute( 'class', 'button button-secondary' );
            $a->setAttribute( 'href', self::launch_href( (string) ( $_SESSION['token'] ?? '' ), (string) $user ) );
            $a->setAttribute( 'target', '_blank' );
            $a->setAttribute( 'rel', 'noopener' );
            $a->setAttribute( 'title', 'Open Mail Catcher' );
            $ic = $doc->createElement( 'i' );
            $ic->setAttribute( 'class', 'fas fa-envelope icon-blue' );
            $ic->setAttribute( 'style', 'margin-right:5px;' );
            $a->appendChild( $ic );
            $a->appendChild( $doc->createTextNode( 'Mail Catcher' ) );
            $anchor->parentNode->insertBefore( $a, $anchor->nextSibling );
            return $xpath;
        }

        private function is_admin_context() {
            return isset( $_SESSION['userContext'] ) && $_SESSION['userContext'] === 'admin' && ! empty( $_SESSION['user'] );
        }

        private function is_admin_session() {
            return $this->is_admin_context() && empty( $_SESSION['look'] );
        }

        /**
         * Add the Mail Catcher settings button to Server > Configure, next to
         * the other configuration ribbon buttons (e.g. WebScale).
         */
        public function hcpp_edit_server_xpath( $xpath ) {
            if ( ! $this->is_admin_session() ) return $xpath;
            $anchor = $xpath->query( "//div[contains(@class,'toolbar-buttons')]/a[@href='/edit/server/hestiaweb/']" )->item( 0 );
            if ( ! $anchor ) {
                $anchor = $xpath->query( "//div[contains(@class,'toolbar-buttons')]/a[last()]" )->item( 0 );
            }
            if ( ! $anchor ) return $xpath;
            $ws = $xpath->query( "//div[contains(@class,'toolbar-buttons')]/a[normalize-space(.)='WebScale']" )->item( 0 );
            $before = $ws ? $ws : $anchor;
            $doc = $xpath->document;
            $a = $doc->createElement( 'a' );
            $a->setAttribute( 'href', '/list/server/?p=mailcatcher' );
            $a->setAttribute( 'class', 'button button-secondary' );
            $a->setAttribute( 'title', 'Mail Catcher' );
            $ic = $doc->createElement( 'i' );
            $ic->setAttribute( 'class', 'fas fa-envelope icon-blue' );
            $a->appendChild( $ic );
            $a->appendChild( $doc->createTextNode( 'Mail Catcher' ) );
            $before->parentNode->insertBefore( $a, $before->nextSibling );
            return $xpath;
        }
    }
}
