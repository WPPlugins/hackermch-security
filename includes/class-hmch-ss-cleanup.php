<?php
/**
 * Nettoyage à la désinstallation : options, cron, index CVE téléchargé.
 *
 * Avec Freemius, il ne faut PAS de fichier uninstall.php (il empêcherait le SDK de
 * suivre la désinstallation) : ce nettoyage est branché sur l'action
 * « after_uninstall » du SDK. Les données de licence sont supprimées par le SDK.
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Cleanup {
	public static function run() {
		delete_option( 'hmch_ss_settings' );
		delete_option( 'hmch_ss_last_report' );
		delete_option( 'hmch_ss_feed_status' );
		delete_option( 'hmch_ss_scan_quota' );
		delete_option( 'hmch_ss_history' );       // Pro
		delete_option( 'hmch_ss_pro_settings' );  // Pro
		wp_clear_scheduled_hook( 'hmch_ss_pro_scan_event' );
		delete_transient( 'hmch_ss_wporg_meta' );
		wp_clear_scheduled_hook( 'hmch_ss_refresh_feed_event' );

		$uploads = wp_upload_dir( null, false );
		$dir     = trailingslashit( $uploads['basedir'] ) . 'hackermch-security';
		foreach ( array( 'wp-vulndb.json.gz', 'index.php', '.htaccess' ) as $file ) {
			if ( file_exists( $dir . '/' . $file ) ) {
				wp_delete_file( $dir . '/' . $file );
			}
		}
		if ( is_dir( $dir ) ) {
			rmdir( $dir ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- dossier vide créé par le plugin.
		}
	}
}
