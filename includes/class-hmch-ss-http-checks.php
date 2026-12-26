<?php
/**
 * Black-box checks against this site's own URLs, as an anonymous visitor sees them.
 * Port of the passive HackerMCH response analysis plus WordPress-specific probes.
 *
 * Every probe validates the CONTENT it gets back (a .git/HEAD must start with
 * "ref:", a config backup must contain DB_PASSWORD…), so a catch-all page answering
 * 200 everywhere does not produce findings. Bodies are never copied into the report.
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Http_Checks {

	/**
	 * @return array{0: array, 1: array} findings, errors
	 */
	public static function run() {
		$findings = array();
		$errors   = array();

		$home     = HMCH_SS_Target::url_home();
		$response = HMCH_SS_Target::get( $home );
		if ( is_wp_error( $response ) ) {
			$errors[] = sprintf(
				'HTTP checks skipped: the site could not reach itself (%s). Some hosts block loopback requests.',
				$response->get_error_message()
			);
			return array( $findings, $errors );
		}

		self::transport( $home, $response, $findings );
		self::hardening_headers( $home, $response, $findings );
		self::disclosure( $home, $response, $findings );

		foreach ( self::probes() as $probe ) {
			if ( ! HMCH_SS_Target::is_own( $probe['url'] ) ) {
				continue; // e.g. wp-content served from a CDN host: not this site, not probed.
			}
			$r = HMCH_SS_Target::get( $probe['url'] );
			if ( is_wp_error( $r ) ) {
				$errors[] = sprintf( 'Probe %s failed: %s', HMCH_SS_Target::location( $probe['url'] ), $r->get_error_message() );
				continue;
			}
			$code     = (int) wp_remote_retrieve_response_code( $r );
			$body     = (string) wp_remote_retrieve_body( $r );
			$evidence = call_user_func( $probe['check'], $code, $body, $r );
			if ( null !== $evidence ) {
				$findings[] = HMCH_SS_Scanner::finding(
					$probe['severity'],
					'http',
					$probe['id'],
					$probe['title'],
					HMCH_SS_Target::location( $probe['url'] ),
					$evidence,
					$probe['fix']
				);
			}
		}

		return array( $findings, $errors );
	}

	private static function transport( $url, $r, array &$findings ) {
		$loc = HMCH_SS_Target::location( $url );
		if ( 'https' !== wp_parse_url( $url, PHP_URL_SCHEME ) ) {
			$findings[] = HMCH_SS_Scanner::finding(
				'medium', 'http', 'HTTP-CLEARTEXT', 'Site address uses plain HTTP', $loc,
				'home_url() starts with http://',
				'Serve the site over HTTPS and update the WordPress and Site Address settings.'
			);
			return;
		}

		$hsts = HMCH_SS_Target::header( $r, 'strict-transport-security' );
		if ( '' === $hsts ) {
			$findings[] = HMCH_SS_Scanner::finding(
				'low', 'http', 'HSTS-MISSING', 'HTTPS response has no Strict-Transport-Security policy', $loc,
				'Strict-Transport-Security header absent',
				'Send Strict-Transport-Security: max-age=31536000; includeSubDomains (web server or CDN).'
			);
		} elseif ( ! preg_match( '/(?:^|;)\s*max-age\s*=\s*(\d+)/i', $hsts, $m ) || (int) $m[1] < 31536000 ) {
			$findings[] = HMCH_SS_Scanner::finding(
				'low', 'http', 'HSTS-WEAK', 'HSTS max-age missing or shorter than one year', $loc,
				'Strict-Transport-Security: ' . self::clip( $hsts ),
				'Set max-age to 31536000 or more.'
			);
		}
	}

	private static function hardening_headers( $url, $r, array &$findings ) {
		$loc = HMCH_SS_Target::location( $url );
		$csp = HMCH_SS_Target::header( $r, 'content-security-policy' );

		if ( 'nosniff' !== strtolower( trim( HMCH_SS_Target::header( $r, 'x-content-type-options' ) ) ) ) {
			$findings[] = HMCH_SS_Scanner::finding(
				'low', 'http', 'HEADER-NOSNIFF', 'X-Content-Type-Options: nosniff not set', $loc,
				'header absent or not "nosniff"',
				'Send X-Content-Type-Options: nosniff.'
			);
		}
		if ( '' === HMCH_SS_Target::header( $r, 'x-frame-options' ) && false === stripos( $csp, 'frame-ancestors' ) ) {
			$findings[] = HMCH_SS_Scanner::finding(
				'low', 'http', 'HEADER-CLICKJACKING', 'Pages can be framed by any site (clickjacking)', $loc,
				'no X-Frame-Options and no CSP frame-ancestors',
				"Send X-Frame-Options: SAMEORIGIN or Content-Security-Policy: frame-ancestors 'self'."
			);
		}
		if ( '' === $csp ) {
			$findings[] = HMCH_SS_Scanner::finding(
				'info', 'http', 'HEADER-CSP', 'No Content-Security-Policy', $loc,
				'Content-Security-Policy header absent',
				'Start with a report-only CSP and tighten it progressively.'
			);
		}
	}

	private static function disclosure( $url, $r, array &$findings ) {
		$loc = HMCH_SS_Target::location( $url );

		foreach ( array( 'server', 'x-powered-by' ) as $name ) {
			$value = HMCH_SS_Target::header( $r, $name );
			if ( '' !== $value && preg_match( '/\d+\.\d+/', $value ) ) {
				$findings[] = HMCH_SS_Scanner::finding(
					'low', 'http', 'VERSION-DISCLOSURE', 'Software version disclosed in a response header', $loc,
					$name . ': ' . self::clip( $value ),
					'Hide version banners (server_tokens off, expose_php = Off, ServerTokens Prod).'
				);
			}
		}

		$body = (string) wp_remote_retrieve_body( $r );
		if ( preg_match( '/<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]+)/i', $body, $m ) ) {
			$findings[] = HMCH_SS_Scanner::finding(
				'low', 'http', 'WP-VERSION-DISCLOSURE', 'WordPress version published in the generator meta tag', $loc,
				'generator: WordPress ' . $m[1],
				"remove_action( 'wp_head', 'wp_generator' ); keeping WordPress up to date matters more than hiding it."
			);
		}
	}

	/**
	 * Probes, all on this site. 'check' returns an evidence string, or null when the
	 * response does not prove the issue.
	 */
	private static function probes() {
		$uploads = wp_upload_dir( null, false );
		$probes  = array(
			array(
				'id'       => 'WP-XMLRPC-ENABLED',
				'severity' => 'medium',
				'title'    => 'XML-RPC endpoint is enabled',
				'url'      => site_url( '/xmlrpc.php' ),
				'fix'      => 'Disable XML-RPC unless Jetpack or the mobile app need it (add_filter( \'xmlrpc_enabled\', \'__return_false\' ) and block xmlrpc.php at the web server): it amplifies password brute force (system.multicall).',
				'check'    => static function ( $code, $body ) {
					return ( 405 === $code && false !== strpos( $body, 'XML-RPC server accepts POST requests only' ) )
						? 'GET xmlrpc.php answers the XML-RPC banner (HTTP 405)' : null;
				},
			),
			array(
				'id'       => 'WP-REST-USER-ENUM',
				'severity' => 'medium',
				'title'    => 'User accounts listed by the public REST API',
				'url'      => rest_url( 'wp/v2/users' ),
				'fix'      => 'Restrict the users endpoint to authenticated requests (rest_endpoints filter or a security plugin). Usernames are half of a login.',
				'check'    => static function ( $code, $body ) {
					if ( 200 !== $code ) {
						return null;
					}
					$json = json_decode( $body, true );
					if ( ! is_array( $json ) || ! isset( $json[0]['slug'] ) ) {
						return null;
					}
					return sprintf( '%d account(s) returned anonymously (names not copied)', count( $json ) );
				},
			),
			array(
				'id'       => 'WP-AUTHOR-ENUM',
				'severity' => 'low',
				'title'    => 'Usernames revealed by ?author= redirects',
				'url'      => home_url( '/?author=1' ),
				'fix'      => 'Block ?author=N requests for anonymous visitors, or make author slugs differ from login names.',
				'check'    => static function ( $code, $body, $r ) {
					$location = HMCH_SS_Target::header( $r, 'location' );
					return ( $code >= 300 && $code < 400 && false !== stripos( $location, '/author/' ) )
						? '?author=1 redirects to an /author/<slug>/ URL (slug not copied)' : null;
				},
			),
			array(
				'id'       => 'WP-README-EXPOSED',
				'severity' => 'info',
				'title'    => 'readme.html is publicly readable',
				'url'      => site_url( '/readme.html' ),
				'fix'      => 'Delete readme.html (it comes back with each update) or deny it at the web server.',
				'check'    => static function ( $code, $body ) {
					return ( 200 === $code && false !== stripos( $body, 'WordPress' ) ) ? 'readme.html served (HTTP 200)' : null;
				},
			),
			array(
				'id'       => 'DIRECTORY-LISTING',
				'severity' => 'medium',
				'title'    => 'Directory listing enabled on the uploads folder',
				'url'      => trailingslashit( $uploads['baseurl'] ),
				'fix'      => 'Disable directory indexes (Options -Indexes on Apache, autoindex off on nginx).',
				'check'    => static function ( $code, $body ) {
					return ( 200 === $code && preg_match( '/<title>\s*Index of\b/i', $body ) ) ? 'an "Index of" page is served' : null;
				},
			),
			array(
				'id'       => 'WP-DEBUG-LOG-EXPOSED',
				'severity' => 'high',
				'title'    => 'PHP debug log is publicly readable',
				'url'      => content_url( '/debug.log' ),
				'fix'      => 'Delete wp-content/debug.log, deny *.log at the web server, and set WP_DEBUG_LOG to a path outside the web root.',
				'check'    => static function ( $code, $body ) {
					return ( 200 === $code && preg_match( '/PHP (?:Fatal error|Parse error|Warning|Notice|Deprecated)/', $body ) )
						? 'debug.log served with PHP error entries (content not copied)' : null;
				},
			),
			array(
				'id'       => 'DOTENV-EXPOSED',
				'severity' => 'high',
				'title'    => '.env file is publicly readable',
				'url'      => home_url( '/.env' ),
				'fix'      => 'Move .env outside the web root or deny dotfiles at the web server, then rotate every secret it contains.',
				'check'    => static function ( $code, $body, $r ) {
					$type = HMCH_SS_Target::header( $r, 'content-type' );
					return ( 200 === $code && false === stripos( $type, 'html' ) && preg_match( '/^\s*[A-Z][A-Z0-9_]*\s*=/m', $body ) )
						? '.env served with KEY=value lines (content not copied)' : null;
				},
			),
			array(
				'id'       => 'GIT-EXPOSED',
				'severity' => 'high',
				'title'    => '.git repository is publicly readable',
				'url'      => home_url( '/.git/HEAD' ),
				'fix'      => 'Deny /.git at the web server and deploy without the .git folder: the whole history (and its secrets) can be downloaded.',
				'check'    => static function ( $code, $body ) {
					return ( 200 === $code && 0 === strpos( ltrim( $body ), 'ref: refs/' ) ) ? '.git/HEAD served' : null;
				},
			),
		);

		// wp-config.php itself (PHP not executed) and the usual editor/backup copies.
		foreach ( array( 'wp-config.php', 'wp-config.php.bak', 'wp-config.php.old', 'wp-config.php.save', 'wp-config.php~', 'wp-config.php.orig', 'wp-config.bak', 'wp-config.txt', '.wp-config.php.swp' ) as $file ) {
			$probes[] = array(
				'id'       => 'WP-CONFIG-EXPOSED',
				'severity' => 'critical',
				'title'    => 'WordPress configuration source is publicly readable',
				'url'      => site_url( '/' . $file ),
				'fix'      => 'Delete the copy immediately, then change the database password and the authentication keys/salts.',
				'check'    => static function ( $code, $body ) use ( $file ) {
					return ( 200 === $code && false !== strpos( $body, 'DB_PASSWORD' ) )
						? $file . ' served as source, DB_PASSWORD visible (content not copied)' : null;
				},
			);
		}

		return $probes;
	}

	private static function clip( $value, $max = 120 ) {
		$value = trim( (string) $value );
		return strlen( $value ) > $max ? substr( $value, 0, $max ) . '…' : $value;
	}
}
