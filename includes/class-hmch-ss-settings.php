<?php
/**
 * Plugin settings (one non-autoloaded option).
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Settings {
	const OPTION = 'hmch_ss_settings';

	/** Severities, lowest first. */
	const SEVERITIES = array( 'info', 'low', 'medium', 'high', 'critical' );

	public static function all() {
		$saved = get_option( self::OPTION, array() );
		return wp_parse_args(
			is_array( $saved ) ? $saved : array(),
			array(
				'min_severity' => 'medium',
			)
		);
	}

	public static function save( array $settings ) {
		update_option( self::OPTION, $settings, false );
	}

	public static function min_severity() {
		$s = self::all();
		return in_array( $s['min_severity'], self::SEVERITIES, true ) ? $s['min_severity'] : 'medium';
	}

	public static function severity_rank( $severity ) {
		$rank = array_search( strtolower( (string) $severity ), self::SEVERITIES, true );
		return false === $rank ? 0 : (int) $rank;
	}
}
