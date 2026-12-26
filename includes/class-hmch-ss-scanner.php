<?php
/**
 * Runs the three passes (HTTP, code, known vulnerabilities) and keeps the last report.
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Scanner {
	const REPORT_OPTION = 'hmch_ss_last_report';

	/**
	 * One finding. $source is http | code | vuln | update.
	 */
	public static function finding( $severity, $source, $id, $title, $location, $evidence, $fix, $confidence = 'high' ) {
		return array(
			'severity'   => strtolower( (string) $severity ),
			'source'     => $source,
			'id'         => (string) $id,
			'title'      => (string) $title,
			'location'   => (string) $location,
			'evidence'   => (string) $evidence,
			'fix'        => (string) $fix,
			'confidence' => (string) $confidence,
			'reference'  => '',
		);
	}

	public static function run() {
		$started  = microtime( true );
		$errors   = array();
		$stats    = array();
		$min      = HMCH_SS_Settings::min_severity();
		$min_rank = HMCH_SS_Settings::severity_rank( $min );

		list( $findings, $http_errors ) = HMCH_SS_Http_Checks::run();
		$errors                         = array_merge( $errors, $http_errors );

		$rules = HMCH_SS_Static_Scan::load_rules( $errors );
		if ( $rules ) {
			$findings = array_merge( $findings, HMCH_SS_Static_Scan::run( $rules, $min, $stats, $errors ) );
		}

		HMCH_SS_Vuln_Feed::ensure_fresh(); // a failure is reported by match()
		$findings = array_merge( $findings, HMCH_SS_Vuln_Feed::match( $errors ) );
		$findings = array_merge( $findings, HMCH_SS_Update_Checks::run( $errors ) );

		$findings = self::merge_by_component( $findings );

		// The minimum severity applies to every pass, not only to the code rules.
		$findings = array_values(
			array_filter(
				$findings,
				static function ( $f ) use ( $min_rank ) {
					return HMCH_SS_Settings::severity_rank( $f['severity'] ) >= $min_rank;
				}
			)
		);
		usort(
			$findings,
			static function ( $a, $b ) {
				$by_severity = HMCH_SS_Settings::severity_rank( $b['severity'] ) - HMCH_SS_Settings::severity_rank( $a['severity'] );
				return 0 !== $by_severity ? $by_severity : strcmp( $a['source'] . $a['location'], $b['source'] . $b['location'] );
			}
		);

		$report = array(
			'version'      => HMCH_SS_VERSION,
			'finished_at'  => time(),
			'duration_s'   => round( microtime( true ) - $started, 1 ),
			'min_severity' => $min,
			'findings'     => $findings,
			'stats'        => $stats,
			'errors'       => $errors,
		);
		update_option( self::REPORT_OPTION, $report, false );
		do_action( 'hmch_ss_scan_completed', $report ); // historique Pro, extensions tierces
		return $report;
	}

	/**
	 * One line per vulnerable component: its CVEs are listed together and the
	 * "update available" line of the same component is folded in. The fix names the
	 * version to install, checked against every CVE range: the available update is
	 * recommended only if it is outside all of them.
	 */
	public static function merge_by_component( array $findings ) {
		$vulns     = array();
		$available = array();
		foreach ( $findings as $i => $f ) {
			if ( empty( $f['component'] ) ) {
				continue;
			}
			if ( 'vuln' === $f['source'] ) {
				$vulns[ $f['component'] ][] = $i;
			} elseif ( isset( $f['available'] ) ) {
				$available[ $f['component'] ] = $i;
			}
		}
		if ( ! $vulns ) {
			return $findings;
		}

		$drop = array();
		$out  = array();
		foreach ( $vulns as $component => $indexes ) {
			$items  = array();
			$top    = 'low';
			$first  = $findings[ $indexes[0] ];
			foreach ( $indexes as $i ) {
				$f       = $findings[ $i ];
				$items[] = array(
					'severity'   => $f['severity'],
					'id'         => $f['id'],
					'title'      => $f['title'],
					'reference'  => $f['reference'],
					'ranges'     => $f['ranges'] ?? array(),
					'patched_to' => $f['patched_to'] ?? '',
				);
				if ( HMCH_SS_Settings::severity_rank( $f['severity'] ) > HMCH_SS_Settings::severity_rank( $top ) ) {
					$top = $f['severity'];
				}
				$drop[ $i ] = true;
			}
			usort(
				$items,
				static function ( $a, $b ) {
					return HMCH_SS_Settings::severity_rank( $b['severity'] ) - HMCH_SS_Settings::severity_rank( $a['severity'] );
				}
			);

			$name   = $first['name'] ?? $component;
			$latest = isset( $available[ $component ] ) ? (string) $findings[ $available[ $component ] ]['available'] : '';
			if ( isset( $available[ $component ] ) ) {
				$drop[ $available[ $component ] ] = true;
			}
			$fix = self::merged_fix( $name, $latest, $items );
			if ( false !== strpos( $first['evidence'], '(inactive)' ) ) {
				$fix .= ' Inactive plugins stay reachable on disk: delete it if unused.';
			}

			$count  = count( $items );
			$merged = self::finding(
				$top,
				'vuln',
				1 === $count ? $items[0]['id'] : $count . ' CVEs',
				1 === $count ? $items[0]['title'] : sprintf( '%s: %d known vulnerabilities', $name, $count ),
				$first['location'],
				$first['evidence'] . ( '' !== $latest ? ', ' . $latest . ' available' : '' ),
				$fix
			);
			$merged['reference'] = 1 === $count ? $items[0]['reference'] : '';
			$merged['details']   = 1 === $count ? array() : array_map(
				static function ( $it ) {
					return array_intersect_key( $it, array_flip( array( 'severity', 'id', 'title', 'reference' ) ) );
				},
				$items
			);
			$out[] = $merged;
		}

		foreach ( $findings as $i => $f ) {
			if ( ! isset( $drop[ $i ] ) ) {
				$out[] = $f;
			}
		}
		return $out;
	}

	private static function merged_fix( $name, $latest, array $items ) {
		if ( '' !== $latest ) {
			$still = array();
			foreach ( $items as $it ) {
				if ( HMCH_SS_Vuln_Feed::is_affected( $latest, $it['ranges'] ) ) {
					$still[] = $it['id'];
				}
			}
			if ( ! $still ) {
				return sprintf( 'Update %s to %s (available now in Dashboard → Updates): that version is outside the affected range of %s.', $name, $latest, 1 === count( $items ) ? 'this vulnerability' : 'all ' . count( $items ) . ' vulnerabilities' );
			}
			return sprintf( 'Even the latest version %s is still affected by %s: deactivate and delete %s until a fixed release is out, or replace it.', $latest, implode( ', ', $still ), $name );
		}

		// No update offered by WordPress: rely on the fixed versions named by the advisories.
		$targets = array();
		$unknown = array();
		foreach ( $items as $it ) {
			if ( '' !== $it['patched_to'] ) {
				$targets[] = $it['patched_to'];
			} else {
				$unknown[] = $it['id'];
			}
		}
		if ( ! $unknown ) {
			usort( $targets, 'version_compare' );
			return sprintf( 'Update %s to %s or later.', $name, end( $targets ) );
		}
		return sprintf( 'No fixed release is known for %s and no update is offered: deactivate and delete %s, or replace it.', implode( ', ', $unknown ), $name );
	}

	/**
	 * Score de santé 0–100 du dernier rapport. Chaque gravité retire des points,
	 * avec un plafond par gravité pour qu'une avalanche d'alertes basses ne pèse
	 * jamais autant qu'une seule faille critique.
	 *
	 * @return array{score:int,grade:string,status:string,counts:array}
	 */
	public static function health_score( array $findings ) {
		$counts = array( 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 );
		foreach ( $findings as $f ) {
			if ( isset( $counts[ $f['severity'] ] ) ) {
				$counts[ $f['severity'] ]++;
			}
		}
		$penalty = min( 60, 25 * $counts['critical'] )
			+ min( 40, 8 * $counts['high'] )
			+ min( 20, 3 * $counts['medium'] )
			+ min( 10, $counts['low'] );
		$score   = max( 0, 100 - $penalty );

		if ( $score >= 90 ) {
			$grade  = 'A';
			$status = 'good';
		} elseif ( $score >= 75 ) {
			$grade  = 'B';
			$status = 'warning';
		} elseif ( $score >= 50 ) {
			$grade  = 'C';
			$status = 'serious';
		} else {
			$grade  = 'D';
			$status = 'critical';
		}
		return array( 'score' => $score, 'grade' => $grade, 'status' => $status, 'counts' => $counts );
	}

	public static function last_report() {
		$r = get_option( self::REPORT_OPTION, null );
		return is_array( $r ) ? $r : null;
	}
}
