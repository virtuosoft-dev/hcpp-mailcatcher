<?php
/**
 * Plugin Name: MailCatcher
 * Plugin URI: https://github.com/virtuosoft-dev/hcpp-mailcatcher
 * Description: Simulated outgoing mail per HestiaCP user with a private Mailpit viewer.
 * Version: 3.0.0
 * Author: Virtuosoft (Stephen J. Carnam)
 */

// Register the install and uninstall scripts
global $hcpp;
require_once( dirname(__FILE__) . '/mailcatcher.php' );

$hcpp->register_install_script( dirname(__FILE__) . '/install' );
$hcpp->register_uninstall_script( dirname(__FILE__) . '/uninstall' );
$hcpp->register_plugin( MailCatcher::class );
