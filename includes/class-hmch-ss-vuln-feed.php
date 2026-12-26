<?php
/**
 * Known vulnerabilities of the installed core, plugins and themes.
 *
 * Source: the HackerMCH WordPress vulnerability index, built every day from the
 * official CVE List (cvelistV5) by `hackermch-scan wp-vulndb-build` and published
 * as a GitHub release asset. No API key, no account: one public HTTPS download a
 * day. The request carries nothing about the site.
 *
 * Index format (schema 1):
 *   { "schema": 1, "generated_at": "...", "records": n, "components": m,
 *     "index": { "plugin:<slug>" | "theme:<slug>" | "core:wordpress": [
 *       { "cve", "title", "score", "rating", "ref", "name",
 *         "ranges": [[from, from_inclusive, to, to_inclusive]], "patched": [] } ] } }
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Vuln_Feed {
	const FEED_URL      = 'https://github.com/charouel/hackermch-vulndb/releases/download/wp-vulndb/wp-vulndb.json.gz';
	const SCHEMA        = 1;
	const STATUS_OPTION = 'hmch_ss_feed_status';
	const INDEX_FILE    = 'wp-vulndb.json.gz';

	public static function storage_dir() {
		$uploads = wp_upload_dir( null, false );
		return trailingslashit( $uploads['basedir'] ) . 'hackermch-security';
	}

	public static function status() {
		$s = get_option( self::STATUS_OPTION, array() );
		return is_array( $s ) ? $s : array();
	}

	const MAX_AGE     = 12 * HOUR_IN_SECONDS; // the index is rebuilt once a day
	const RETRY_AFTER = HOUR_IN_SECONDS;      // after a failed download

	/**
	 * Downloads the index when it is missing or older than MAX_AGE. Called before
	 * every scan, so a site whose WP-Cron is broken still scans with a fresh index.
	 */
	public static function ensure_fresh() {
		$status  = self::status();
		$on_disk = file_exists( self::storage_dir() . '/' . self::INDEX_FILE );
		$age     = time() - (int) ( $status['updated_at'] ?? 0 );
		if ( $on_disk && $age < self::MAX_AGE ) {
			return true;
		}
		if ( ! empty( $status['failed_at'] ) && time() - (int) $status['failed_at'] < self::RETRY_AFTER && $on_disk ) {
			return true; // Recent failure: scan with the copy we have, retry later.
		}
		return self::refresh();
	}

	/**
	 * Downloads the index, validates it, and keeps it on disk (still gzipped).
	 *
	 * @return bool
	 */
	public static function refresh() {
		if ( ! function_exists( 'gzdecode' ) ) {
			return self::fail( 'PHP zlib extension missing: cannot read the vulnerability index.' );
		}
		if ( ! function_exists( 'wp_tempnam' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$tmp = wp_tempnam( 'hmch-ss-vulndb' );

		$response = wp_remote_get(
			self::FEED_URL,
			array(
				'timeout'    => 120,
				'stream'     => true,
				'filename'   => $tmp,
				'user-agent' => HMCH_SS_Target::USER_AGENT,
			)
		);
		if ( is_wp_error( $response ) ) {
			wp_delete_file( $tmp );
			return self::fail( 'Download failed: ' . $response->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 200 !== $code ) {
			wp_delete_file( $tmp );
			return self::fail( 'Unexpected HTTP ' . $code . ' from ' . self::FEED_URL . '.' );
		}

		$error = '';
		$doc   = self::decode( (string) file_get_contents( $tmp ), $error );
		if ( null === $doc ) {
			wp_delete_file( $tmp );
			return self::fail( $error );
		}

		$dir = self::storage_dir();
		if ( ! wp_mkdir_p( $dir ) ) {
			wp_delete_file( $tmp );
			return self::fail( 'Cannot create ' . $dir . '.' );
		}
		if ( ! file_exists( $dir . '/index.php' ) ) {
			file_put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n" );
			file_put_contents( $dir . '/.htaccess', "Require all denied\nDeny from all\n" );
		}
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ! WP_Filesystem() || ! $wp_filesystem->move( $tmp, $dir . '/' . self::INDEX_FILE, true ) ) {
			wp_delete_file( $tmp );
			return self::fail( 'Cannot write the vulnerability index.' );
		}

		update_option(
			self::STATUS_OPTION,
			array(
				'ok'           => true,
				'updated_at'   => time(),
				'generated_at' => (string) $doc['generated_at'],
				'records'      => (int) $doc['records'],
				'components'   => (int) $doc['components'],
				'message'      => '',
			),
			false
		);
		return true;
	}

	/**
	 * gzip bytes → validated document, or null with $error set. An empty index is
	 * refused: it would read as "no vulnerability".
	 */
	public static function decode( $gz, &$error ) {
		wp_raise_memory_limit( 'admin' ); // tens of MB once decoded
		// Check the gzip magic bytes first; '@' then only covers a truncated archive,
		// for which gzdecode() raises a warning before returning false.
		$json = "\x1f\x8b" === substr( $gz, 0, 2 ) ? @gzdecode( $gz ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $json ) {
			$error = 'The vulnerability index is not a valid gzip file.';
			return null;
		}
		$doc = json_decode( $json, true );
		unset( $json );
		if ( ! is_array( $doc ) || ! isset( $doc['index'] ) || ! is_array( $doc['index'] ) ) {
			$error = 'The vulnerability index is not valid JSON (' . json_last_error_msg() . ').';
			return null;
		}
		if ( self::SCHEMA !== (int) ( $doc['schema'] ?? 0 ) ) {
			$error = 'Vulnerability index schema ' . (int) ( $doc['schema'] ?? 0 ) . ' is not supported: update the plugin.';
			return null;
		}
		if ( (int) ( $doc['records'] ?? 0 ) <= 0 || ! $doc['index'] ) {
			$error = 'The vulnerability index is empty.';
			return null;
		}
		$doc += array(
			'generated_at' => '',
			'components'   => count( $doc['index'] ),
		);
		return $doc;
	}

	/** True when $version falls in one of the [from, to] ranges ("*" = unbounded). */
	public static function is_affected( $version, array $ranges ) {
		$version = trim( (string) $version );
		if ( '' === $version ) {
			return false;
		}
		foreach ( $ranges as $r ) {
			if ( ! is_array( $r ) || count( $r ) < 4 ) {
				continue;
			}
			list( $from, $from_inc, $to, $to_inc ) = $r;
			$lower = '*' === $from || '' === $from || version_compare( $version, $from, $from_inc ? '>=' : '>' );
			$upper = '*' === $to || '' === $to || version_compare( $version, $to, $to_inc ? '<=' : '<' );
			if ( $lower && $upper ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @return array findings
	 */
	public static function match( array &$errors ) {
		$file  = self::storage_dir() . '/' . self::INDEX_FILE;
		$error = '';
		$doc   = is_readable( $file ) ? self::decode( (string) file_get_contents( $file ), $error ) : null;
		if ( null === $doc ) {
			$status   = self::status();
			$errors[] = 'Vulnerability check skipped: the vulnerability index is not available yet'
				. ( '' !== $error ? ' (' . $error . ').' : ( empty( $status['message'] ) ? '.' : ' (' . $status['message'] . ').' ) );
			return array();
		}
		$index = $doc['index'];

		$findings = array();
		foreach ( self::installed_components() as $c ) {
			$key = $c['type'] . ':' . $c['slug'];
			if ( empty( $index[ $key ] ) || ! is_array( $index[ $key ] ) ) {
				continue;
			}
			foreach ( $index[ $key ] as $v ) {
				if ( ! is_array( $v ) || ! self::is_affected( $c['version'], (array) ( $v['ranges'] ?? array() ) ) ) {
					continue;
				}
				$patched = array_values( array_map( 'strval', (array) ( $v['patched'] ?? array() ) ) );
				$fix     = $patched
					? sprintf( 'Update %s to %s or later.', $c['name'], self::lowest_above( $patched, $c['version'] ) )
					: sprintf( 'Update %s to the latest version and check the advisory for the fixed release; if none exists, deactivate and delete it.', $c['name'] );
				if ( 'plugin' === $c['type'] && ! $c['active'] ) {
					$fix .= ' Inactive plugins stay reachable on disk: delete it if unused.';
				}
				$cve                  = (string) ( $v['cve'] ?? '' );
				$finding              = HMCH_SS_Scanner::finding(
					self::severity( $v ),
					'vuln',
					'' !== $cve ? $cve : 'WP-VULN',
					'' !== (string) ( $v['title'] ?? '' ) ? (string) $v['title'] : 'Known vulnerability in ' . $c['name'],
					$c['type'] . ': ' . $c['slug'],
					sprintf( '%s %s installed%s', $c['name'], $c['version'], ( 'plugin' === $c['type'] && ! $c['active'] ) ? ' (inactive)' : '' ),
					$fix
				);
				// Own entries (HMCH-…) have no cve.org page: only fall back to it for CVE ids.
				$finding['reference'] = (string) ( $v['ref'] ?? ( 0 === strpos( $cve, 'CVE-' ) ? 'https://www.cve.org/CVERecord?id=' . $cve : '' ) );
				// Used by HMCH_SS_Scanner::merge_by_component() to group lines and judge the available update.
				$finding['component']  = $key;
				$finding['name']       = $c['name'];
				$finding['version']    = $c['version'];
				$finding['ranges']     = (array) ( $v['ranges'] ?? array() );
				$finding['patched_to'] = $patched ? self::lowest_above( $patched, $c['version'] ) : '';
				$findings[]           = $finding;
			}
		}
		return $findings;
	}

	/** Core, plugins (slug = folder name) and themes (slug = stylesheet). */
	public static function installed_components() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$components = array(
			array(
				'type'    => 'core',
				'slug'    => 'wordpress',
				'name'    => 'WordPress',
				'version' => get_bloginfo( 'version' ),
				'active'  => true,
			),
		);
		foreach ( get_plugins() as $file => $data ) {
			$dir          = dirname( $file );
			$components[] = array(
				'type'    => 'plugin',
				'slug'    => strtolower( '.' === $dir ? basename( $file, '.php' ) : $dir ),
				'name'    => $data['Name'] ? $data['Name'] : $file,
				'version' => (string) $data['Version'],
				'active'  => is_plugin_active( $file ),
			);
		}
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$components[] = array(
				'type'    => 'theme',
				'slug'    => strtolower( $stylesheet ),
				'name'    => (string) $theme->get( 'Name' ),
				'version' => (string) $theme->get( 'Version' ),
				'active'  => true,
			);
		}
		return $components;
	}

	private static function severity( array $v ) {
		$rating = strtolower( (string) ( $v['rating'] ?? '' ) );
		if ( in_array( $rating, array( 'critical', 'high', 'medium', 'low' ), true ) ) {
			return $rating;
		}
		$score = isset( $v['score'] ) && is_numeric( $v['score'] ) ? (float) $v['score'] : null;
		if ( null === $score ) {
			return 'medium';
		}
		return $score >= 9 ? 'critical' : ( $score >= 7 ? 'high' : ( $score >= 4 ? 'medium' : 'low' ) );
	}

	/** Smallest patched version above the installed one (several branches may be patched). */
	private static function lowest_above( array $patched, $installed ) {
		$candidates = array_filter(
			$patched,
			static function ( $p ) use ( $installed ) {
				return version_compare( $p, $installed, '>' );
			}
		);
		if ( ! $candidates ) {
			return implode( ' / ', $patched );
		}
		usort( $candidates, 'version_compare' );
		return reset( $candidates );
	}

	private static function fail( $message ) {
		$status              = self::status();
		$status['ok']        = false;
		$status['message']   = $message;
		$status['failed_at'] = time();
		update_option( self::STATUS_OPTION, $status, false );
		return false;
	}
}
