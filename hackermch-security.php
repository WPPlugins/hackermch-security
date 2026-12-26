<?php

/**
 * Plugin Name:       HackerMCH Security
 * Description:       Audits only the site it is installed on: HTTP hardening and exposed files on its own domain, risky code patterns in wp-content (HackerMCH rule pack) and known vulnerabilities of the installed core, plugins and themes (CVE List, no API key).
 * Version:           1.0.7
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            HackerMCH
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       hackermch-security
 */
if ( !defined( 'ABSPATH' ) ) {
    exit;
}
/*
 * Version gratuite et version Pro installées en même temps (dossiers
 * hackermch-security et hackermch-security-premium) : la seconde chargée ne
 * redéclare rien (tout est dans le bloc else, les fonctions PHP de premier
 * niveau étant déclarées avant exécution), elle signale seulement son fichier à Freemius, qui active la
 * bonne version et désactive l'autre (mécanisme officiel du SDK).
 * Freemius remplace « true » par « false » dans la version gratuite générée.
 */
if ( function_exists( 'hmch_ss_fs' ) ) {
    if ( hmch_ss_fs() ) {
        hmch_ss_fs()->set_basename( false, __FILE__ );
    }
} else {
    // Tout le plugin est dans ce bloc : rien n'est déclaré si une autre copie est déjà chargée.
    define( 'HMCH_SS_VERSION', '1.0.7' );
    define( 'HMCH_SS_FILE', __FILE__ );
    define( 'HMCH_SS_DIR', plugin_dir_path( __FILE__ ) );
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-settings.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-target.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-http-checks.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-static-scan.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-vuln-feed.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-update-checks.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-scanner.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-license.php';
    require_once HMCH_SS_DIR . 'includes/class-hmch-ss-cleanup.php';
    // Licence (Freemius) : chargée partout, le SDK synchronise la licence aussi hors admin.
    HMCH_SS_License::init();
    /** Instance Freemius (convention du SDK : helper global). */
    function hmch_ss_fs() {
        return HMCH_SS_License::fs();
    }

    // Fonctions Pro : ce bloc et le dossier includes/pro/ sont retirés par Freemius
    // de la version gratuite (wordpress.org). Accès réel contrôlé par is_premium().
    if ( HMCH_SS_License::is_configured() ) {
    }
    define( 'HMCH_SS_CRON_HOOK', 'hmch_ss_refresh_feed_event' );
    register_activation_hook( __FILE__, 'hmch_ss_activate' );
    register_deactivation_hook( __FILE__, 'hmch_ss_deactivate' );
    /**
     * Index refresh twice a day (the index is rebuilt daily), plus a first download right
     * after activation. Each scan also refreshes a stale index itself (ensure_fresh).
     */
    function hmch_ss_activate() {
        hmch_ss_schedule();
        wp_schedule_single_event( time() + MINUTE_IN_SECONDS, HMCH_SS_CRON_HOOK );
    }

    function hmch_ss_schedule() {
        if ( 'twicedaily' !== wp_get_schedule( HMCH_SS_CRON_HOOK ) ) {
            wp_clear_scheduled_hook( HMCH_SS_CRON_HOOK );
            wp_schedule_event( time() + HOUR_IN_SECONDS, 'twicedaily', HMCH_SS_CRON_HOOK );
        }
    }

    // Plugin replaced without reactivation (zip upload): fix the schedule on the next admin load.
    add_action( 'admin_init', 'hmch_ss_schedule' );
    function hmch_ss_deactivate() {
        wp_clear_scheduled_hook( HMCH_SS_CRON_HOOK );
    }

    add_action( HMCH_SS_CRON_HOOK, array('HMCH_SS_Vuln_Feed', 'refresh') );
    if ( is_admin() ) {
        require_once HMCH_SS_DIR . 'admin/class-hmch-ss-admin.php';
        HMCH_SS_Admin::init();
    }
}