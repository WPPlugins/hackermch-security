<?php
/**
 * The one and only scan target: this site.
 *
 * Every HTTP probe goes through get(), which refuses any URL whose host is not the
 * host of home_url() or site_url(). The plugin never touches another domain; the
 * only other outbound call is the vulnerability-feed download (data, not a scan).
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Target {
	const USER_AGENT = 'HackerMCH-Security/0.1 (self-audit)';

	/** Hosts this site answers on (home and WordPress address can differ). */
	public static function allowed_hosts() {
		$hosts = array();
		foreach ( array( home_url(), site_url() ) as $url ) {
			$host = wp_parse_url( $url, PHP_URL_HOST );
			if ( is_string( $host ) && '' !== $host ) {
				$hosts[] = strtolower( $host );
			}
		}
		return array_values( array_unique( $hosts ) );
	}

	public static function url_home() {
		return home_url( '/' );
	}

	public static function is_own( $url ) {
		$host = wp_parse_url( $url, PHP_URL_HOST );
		return is_string( $host ) && in_array( strtolower( $host ), self::allowed_hosts(), true );
	}

	/**
	 * GET one URL of this site. Redirects are not followed (a redirect could leave
	 * the domain); callers inspect the 3xx themselves.
	 *
	 * @return array|WP_Error
	 */
	public static function get( $url, $max_bytes = 262144 ) {
		if ( ! self::is_own( $url ) ) {
			return new WP_Error( 'hmch_ss_off_site', sprintf( 'Refused: %s is not this site.', $url ) );
		}
		return wp_remote_get(
			$url,
			array(
				'timeout'             => 10,
				'redirection'         => 0,
				'user-agent'          => self::USER_AGENT,
				// Same policy WordPress core applies to its own loopback requests.
				'sslverify'           => apply_filters( 'https_local_ssl_verify', false ),
				'limit_response_size' => $max_bytes,
				'headers'             => array( 'Cache-Control' => 'no-cache' ),
			)
		);
	}

	/** First value of a response header, as a string. */
	public static function header( $response, $name ) {
		$value = wp_remote_retrieve_header( $response, $name );
		if ( is_array( $value ) ) {
			$value = reset( $value );
		}
		return is_string( $value ) ? $value : '';
	}

	/** Path (and query) of a URL, for report locations: no scheme/host noise. */
	public static function location( $url ) {
		$path  = (string) wp_parse_url( $url, PHP_URL_PATH );
		$query = (string) wp_parse_url( $url, PHP_URL_QUERY );
		return ( '' === $path ? '/' : $path ) . ( '' === $query ? '' : '?' . $query );
	}
}
