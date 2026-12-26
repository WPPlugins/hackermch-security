<?php
/**
 * Outdated and abandoned components.
 *
 * 1. Updates available: read from WordPress's own update data (the transients core
 *    fills from its twice-daily update check). No request of our own.
 * 2. Abandoned / closed: the public wordpress.org plugin and theme info API (no key),
 *    the same service WordPress core already queries for updates. Results are cached
 *    for a day. A slug that is not on wordpress.org (premium, custom) is skipped, and
 *    a slug whose wordpress.org name differs from the installed one is treated as a
 *    different product, never reported.
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Update_Checks {
	const CACHE_KEY       = 'hmch_ss_wporg_meta';
	const CACHE_TTL       = DAY_IN_SECONDS;
	const ABANDONED_YEARS = 2;
	const TIME_BUDGET_S   = 20;
	const API_PLUGINS     = 'https://api.wordpress.org/plugins/info/1.2/';
	const API_THEMES      = 'https://api.wordpress.org/themes/info/1.2/';

	/**
	 * @return array Findings.
	 */
	public static function run( array &$errors ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$findings = self::updates_available();
		$findings = array_merge( $findings, self::dev_tools() );
		$php      = self::php_version();
		if ( $php ) {
			$findings[] = $php;
		}
		return array_merge( $findings, self::abandoned( $errors ) );
	}

	/* ------------------------------------------------------------------ */
	/* Development / admin power tools left on a production site           */
	/* ------------------------------------------------------------------ */

	/**
	 * Slug => [ kind, why ]. "power" tools run PHP, browse files or open the database
	 * from wp-admin: a stolen admin session becomes full server access, and several
	 * had critical CVEs. "debug" tools expose queries, paths and environment data.
	 */
	const DEV_TOOLS = array(
		'debug-bar-console'       => array( 'power', 'runs arbitrary PHP and SQL from wp-admin' ),
		'wp-file-manager'         => array( 'power', 'browses and edits server files from wp-admin' ),
		'file-manager-advanced'   => array( 'power', 'browses and edits server files from wp-admin' ),
		'ari-adminer'             => array( 'power', 'opens the database (Adminer) from wp-admin' ),
		'wp-phpmyadmin-extension' => array( 'power', 'opens the database (phpMyAdmin) from wp-admin' ),
		'query-monitor'           => array( 'debug', 'exposes SQL queries, file paths and environment details' ),
		'debug-bar'               => array( 'debug', 'exposes SQL queries, file paths and environment details' ),
		'wp-debugging'            => array( 'debug', 'turns on WP_DEBUG and debug logging' ),
	);

	private static function dev_tools() {
		$findings = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug = self::slug_of( $file );
			if ( ! isset( self::DEV_TOOLS[ $slug ] ) ) {
				continue;
			}
			list( $kind, $why ) = self::DEV_TOOLS[ $slug ];
			$active             = is_plugin_active( $file );
			$power              = 'power' === $kind;
			if ( ! $power && ! $active ) {
				continue; // An inactive debug panel exposes nothing.
			}
			$findings[] = HMCH_SS_Scanner::finding(
				$power ? ( $active ? 'medium' : 'low' ) : 'low',
				'update',
				$power ? 'WP-ADMIN-POWER-TOOL' : 'WP-DEBUG-TOOL-ACTIVE',
				( $power ? 'Server/database tool installed' : 'Debugging tool active' ) . ' on a production site' . ( $active ? '' : ' (inactive)' ),
				'plugin ' . $slug . ' ' . $data['Version'],
				$data['Name'] . ': ' . $why . '.',
				$power
					? 'Delete it when the task is done; use SFTP or your host panel instead. If you keep it, restrict it to one admin with 2FA.'
					: 'Deactivate and delete it on production; use it on a staging copy.'
			);
		}
		return $findings;
	}

	/* ------------------------------------------------------------------ */
	/* PHP version                                                        */
	/* ------------------------------------------------------------------ */

	/**
	 * End of security support per PHP branch (php.net/supported-versions). Fallback
	 * only: WordPress's own check (wp_check_php_version, the Site Health source) wins
	 * when wordpress.org answers.
	 */
	const PHP_EOL_DATES = array(
		'7.4' => '2022-11-28',
		'8.0' => '2023-11-26',
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
		'8.5' => '2029-12-31',
	);

	private static function php_version( $version = PHP_VERSION, $now = null ) {
		$now    = $now ?? time();
		$branch = implode( '.', array_slice( explode( '.', $version ), 0, 2 ) );
		$eol    = self::PHP_EOL_DATES[ $branch ] ?? ( version_compare( $branch, '7.4', '<' ) ? '2021-12-06' : null );

		$secure = null;
		if ( ! function_exists( 'wp_check_php_version' ) && file_exists( ABSPATH . 'wp-admin/includes/misc.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		if ( function_exists( 'wp_check_php_version' ) ) {
			$info = wp_check_php_version();
			if ( is_array( $info ) && isset( $info['is_secure'] ) ) {
				$secure = (bool) $info['is_secure'];
			}
		}
		$past_eol = $eol && strtotime( $eol . ' 23:59:59 UTC' ) < $now;

		if ( false === $secure || ( null === $secure && $past_eol ) ) {
			return HMCH_SS_Scanner::finding(
				'high',
				'update',
				'PHP-VERSION-EOL',
				'PHP version no longer receives security fixes',
				'PHP ' . $version,
				'PHP ' . $branch . ( $eol ? ' security support ended on ' . $eol : ' is not supported any more' ) . '.',
				'Ask your host to switch the site to a supported PHP version (8.3 or newer). Test plugins on a staging copy first.'
			);
		}
		if ( $eol ) {
			$days = (int) floor( ( strtotime( $eol . ' 23:59:59 UTC' ) - $now ) / DAY_IN_SECONDS );
			if ( $days >= 0 && $days <= 180 ) {
				return HMCH_SS_Scanner::finding(
					'medium',
					'update',
					'PHP-VERSION-EOL-SOON',
					'PHP version reaches end of security support soon',
					'PHP ' . $version,
					'PHP ' . $branch . ' security support ends on ' . $eol . ' (' . $days . ' days).',
					'Plan the switch to a supported PHP version (8.3 or newer) with your host.'
				);
			}
		}
		return null;
	}

	/* ------------------------------------------------------------------ */
	/* 1. Updates available                                                */
	/* ------------------------------------------------------------------ */

	private static function updates_available() {
		$findings = array();

		// Refresh core's update data if stale (old sites often have broken WP-Cron).
		// These core functions throttle themselves: no request when the data is fresh.
		wp_version_check();
		wp_update_plugins();
		wp_update_themes();

		$core = get_site_transient( 'update_core' );
		if ( is_object( $core ) && ! empty( $core->updates ) ) {
			foreach ( $core->updates as $u ) {
				if ( isset( $u->response, $u->current ) && 'upgrade' === $u->response ) {
					$findings[] = HMCH_SS_Scanner::finding(
						'high',
						'update',
						'WP-CORE-OUTDATED',
						'WordPress core is not up to date',
						'WordPress ' . get_bloginfo( 'version' ),
						'Installed ' . get_bloginfo( 'version' ) . ', available ' . $u->current,
						'Update WordPress (Dashboard → Updates). Core updates carry security fixes.'
					);
					$findings[ count( $findings ) - 1 ] += array( 'component' => 'core:wordpress', 'available' => (string) $u->current );
					break;
				}
			}
		}

		$plugins = get_plugins();
		$pt      = get_site_transient( 'update_plugins' );
		if ( is_object( $pt ) && ! empty( $pt->response ) ) {
			foreach ( $pt->response as $file => $u ) {
				if ( ! isset( $plugins[ $file ], $u->new_version ) ) {
					continue;
				}
				$active     = is_plugin_active( $file );
				$findings[] = HMCH_SS_Scanner::finding(
					$active ? 'medium' : 'low',
					'update',
					'WP-PLUGIN-OUTDATED',
					'Plugin update available' . ( $active ? '' : ' (inactive plugin)' ),
					'plugin ' . self::slug_of( $file ) . ' ' . $plugins[ $file ]['Version'],
					$plugins[ $file ]['Name'] . ': installed ' . $plugins[ $file ]['Version'] . ', available ' . $u->new_version,
					$active
						? 'Update the plugin (Dashboard → Updates).'
						: 'Delete the plugin if you do not use it: inactive code stays reachable on disk. Otherwise update it.'
				);
				$findings[ count( $findings ) - 1 ] += array( 'component' => 'plugin:' . self::slug_of( $file ), 'available' => (string) $u->new_version );
			}
		}

		$tt = get_site_transient( 'update_themes' );
		if ( is_object( $tt ) && ! empty( $tt->response ) ) {
			$active_themes = array_unique( array( get_stylesheet(), get_template() ) );
			foreach ( $tt->response as $stylesheet => $u ) {
				$theme = wp_get_theme( $stylesheet );
				if ( ! $theme->exists() || empty( $u['new_version'] ) ) {
					continue;
				}
				$active     = in_array( $stylesheet, $active_themes, true );
				$findings[] = HMCH_SS_Scanner::finding(
					$active ? 'medium' : 'low',
					'update',
					'WP-THEME-OUTDATED',
					'Theme update available' . ( $active ? '' : ' (inactive theme)' ),
					'theme ' . $stylesheet . ' ' . $theme->get( 'Version' ),
					$theme->get( 'Name' ) . ': installed ' . $theme->get( 'Version' ) . ', available ' . $u['new_version'],
					$active ? 'Update the theme (Dashboard → Updates).' : 'Delete unused themes (keep one default theme), or update them.'
				);
				$findings[ count( $findings ) - 1 ] += array( 'component' => 'theme:' . strtolower( $stylesheet ), 'available' => (string) $u['new_version'] );
			}
		}

		return $findings;
	}

	/* ------------------------------------------------------------------ */
	/* 2. Abandoned or closed on wordpress.org                             */
	/* ------------------------------------------------------------------ */

	private static function abandoned( array &$errors ) {
		$findings = array();
		$cache    = get_transient( self::CACHE_KEY );
		$cache    = is_array( $cache ) ? $cache : array();
		$deadline = microtime( true ) + self::TIME_BUDGET_S;
		$timeouts = 0;
		$cutoff   = time() - self::ABANDONED_YEARS * YEAR_IN_SECONDS;

		$items = array();
		foreach ( get_plugins() as $file => $data ) {
			// A plugin that declares its own update server is not a wordpress.org plugin.
			if ( ! empty( $data['UpdateURI'] ) && ! preg_match( '~^(?:https?://)?(?:wordpress\.org|w\.org)/~i', $data['UpdateURI'] ) ) {
				continue;
			}
			$items[] = array( 'plugin', self::slug_of( $file ), (string) $data['Name'], (string) $data['Version'], is_plugin_active( $file ) );
		}
		$active_themes = array_unique( array( get_stylesheet(), get_template() ) );
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$items[] = array( 'theme', (string) $stylesheet, (string) $theme->get( 'Name' ), (string) $theme->get( 'Version' ), in_array( $stylesheet, $active_themes, true ) );
		}

		foreach ( $items as $item ) {
			list( $type, $slug, $name, $version, $active ) = $item;
			$key = $type . ':' . $slug;
			if ( ! array_key_exists( $key, $cache ) ) {
				if ( microtime( true ) > $deadline ) {
					$errors[] = 'wordpress.org check stopped early (time budget): some components were not checked this time.';
					break;
				}
				$meta = self::fetch( $type, $slug );
				if ( null === $meta ) {
					if ( ++$timeouts >= 3 ) {
						$errors[] = 'wordpress.org is unreachable from this server: abandoned/closed check skipped.';
						break;
					}
					continue; // Not cached: retried next scan.
				}
				$cache[ $key ] = $meta;
			}
			$meta = $cache[ $key ];
			if ( empty( $meta['found'] ) || ! self::same_product( $name, $meta['name'] ) ) {
				continue;
			}

			$label = $type . ' ' . $slug . ' ' . $version;
			if ( ! empty( $meta['closed'] ) ) {
				$security = 'security-issue' === $meta['reason'];
				$findings[] = HMCH_SS_Scanner::finding(
					$security ? 'high' : 'medium',
					'update',
					'WP-' . strtoupper( $type ) . '-CLOSED',
					ucfirst( $type ) . ' closed on wordpress.org' . ( $security ? ' for a security issue' : '' ),
					$label,
					$name . ': closed' . ( $meta['closed_date'] ? ' on ' . $meta['closed_date'] : '' ) . ( $meta['reason'] ? ' (reason: ' . $meta['reason'] . ')' : '' ) . '. It will not receive updates.',
					'Remove it and replace it with a maintained alternative.'
				);
				continue;
			}
			$updated = $meta['last_updated'] ? strtotime( $meta['last_updated'] ) : false;
			if ( $updated && $updated < $cutoff ) {
				$years      = floor( ( time() - $updated ) / YEAR_IN_SECONDS );
				$findings[] = HMCH_SS_Scanner::finding(
					$active ? 'medium' : 'low',
					'update',
					'WP-' . strtoupper( $type ) . '-ABANDONED',
					ucfirst( $type ) . ' not updated by its author for ' . $years . '+ years' . ( $active ? '' : ' (inactive)' ),
					$label,
					$name . ': last release on wordpress.org ' . gmdate( 'Y-m-d', $updated ),
					'An abandoned ' . $type . ' gets no security fixes. Replace it with a maintained alternative, or remove it.',
					'medium'
				);
			}
		}

		set_transient( self::CACHE_KEY, $cache, self::CACHE_TTL );
		return $findings;
	}

	/**
	 * @return array|null Metadata, or null when the API could not be reached.
	 */
	private static function fetch( $type, $slug ) {
		$url = add_query_arg(
			array(
				'action'  => 'plugin' === $type ? 'plugin_information' : 'theme_information',
				'request' => array(
					'slug'   => $slug,
					'fields' => array( 'sections' => false, 'description' => false, 'reviews' => false, 'screenshots' => false, 'tags' => false, 'versions' => false, 'banners' => false, 'icons' => false, 'contributors' => false, 'ratings' => false ),
				),
			),
			'plugin' === $type ? self::API_PLUGINS : self::API_THEMES
		);
		$res = wp_remote_get(
			$url,
			array(
				'timeout'    => 8,
				'user-agent' => HMCH_SS_Target::USER_AGENT,
			)
		);
		if ( is_wp_error( $res ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$body = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $body ) ) {
			return ( 404 === $code ) ? array( 'found' => false ) : null;
		}
		if ( isset( $body['error'] ) ) {
			if ( 'closed' === $body['error'] ) {
				return array(
					'found'        => true,
					'closed'       => true,
					'name'         => (string) ( $body['name'] ?? '' ),
					'closed_date'  => (string) ( $body['closed_date'] ?? '' ),
					'reason'       => (string) ( $body['reason'] ?? '' ),
					'last_updated' => '',
				);
			}
			return array( 'found' => false );
		}
		if ( empty( $body['slug'] ) ) {
			return array( 'found' => false );
		}
		return array(
			'found'        => true,
			'closed'       => false,
			'name'         => (string) ( $body['name'] ?? '' ),
			'closed_date'  => '',
			'reason'       => '',
			'last_updated' => (string) ( $body['last_updated'] ?? '' ),
		);
	}

	/** Guards against slug collisions (a premium product sharing a wordpress.org slug). */
	private static function same_product( $installed, $wporg ) {
		$norm = static function ( $s ) {
			$s = strtolower( wp_strip_all_tags( html_entity_decode( (string) $s, ENT_QUOTES ) ) );
			return trim( (string) preg_replace( '/[^a-z0-9]+/', ' ', $s ) );
		};
		$a = $norm( $installed );
		$b = $norm( $wporg );
		if ( '' === $a || '' === $b ) {
			return false;
		}
		return $a === $b || 0 === strpos( $a, $b ) || 0 === strpos( $b, $a );
	}

	private static function slug_of( $file ) {
		$dir = dirname( $file );
		return strtolower( '.' === $dir ? basename( $file, '.php' ) : $dir );
	}
}
