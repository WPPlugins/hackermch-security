<?php
/**
 * Administration : menu principal « HackerMCH Security » et ses sous-menus.
 *
 * Règles appliquées partout :
 * - capacité manage_options sur chaque page ET chaque action ;
 * - toute action passe par admin-post.php en POST avec un nonce dédié ;
 * - les entrées payantes sont vérifiées côté serveur avec HMCH_SS_License::is_premium(),
 *   le cadenas du menu n'est qu'un repère visuel ;
 * - sorties échappées (esc_html, esc_attr, esc_url), entrées assainies.
 *
 * Les fonctions payantes sont dans includes/pro/ (version Pro seulement), retirés
 * par Freemius de la version gratuite (règle 5 de wordpress.org, pas de « trialware ») :
 * elles s'accrochent aux actions hmch_ss_render_page_{slug}.
 *
 * @package HackerMCH_Security
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class HMCH_SS_Admin {
	/** Slug du menu principal = ancien slug de la page Outils (liens existants conservés). */
	const PAGE = 'hackermch-security';

	const CAP = 'manage_options';

	/**
	 * Sous-menus : slug => [ titre, offre ]. Offre : free | mixed | premium.
	 * L'ordre du tableau est l'ordre du menu.
	 */
	public static function pages() {
		$pages = array(
			self::PAGE        => array( __( 'Dashboard', 'hackermch-security' ), 'free' ),
			'hmch-report'     => array( __( 'Report', 'hackermch-security' ), 'free' ),
			'hmch-history'    => array( __( 'History', 'hackermch-security' ), 'mixed' ),
			'hmch-schedule'   => array( __( 'Scheduled scans & alerts', 'hackermch-security' ), 'premium' ),
			'hmch-exports'    => array( __( 'Client reports', 'hackermch-security' ), 'premium' ),
			'hmch-settings'   => array( __( 'Settings', 'hackermch-security' ), 'free' ),
		);
		// Page Licence (compte, clé) : version Pro uniquement.
		if ( HMCH_SS_License::is_pro_build() ) {
			$pages['hmch-license'] = array( __( 'Licence', 'hackermch-security' ), 'free' );
		}
		return $pages;
	}

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'redirect_legacy_url' ) );
		add_action( 'admin_post_hmch_ss_run_scan', array( __CLASS__, 'handle_scan' ) );
		add_action( 'admin_post_hmch_ss_refresh_feed', array( __CLASS__, 'handle_refresh' ) );
		add_action( 'admin_post_hmch_ss_save_settings', array( __CLASS__, 'handle_save' ) );
		add_action( 'admin_post_hmch_ss_export_csv', array( __CLASS__, 'handle_export_csv' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
	}

	/** CSS/JS chargés uniquement sur les pages du plugin. */
	public static function assets( $hook ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- détection de page.
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( ! isset( self::pages()[ $page ] ) ) {
			return;
		}
		wp_enqueue_style( 'hmch-ss-admin', plugins_url( 'admin/assets/admin.css', HMCH_SS_FILE ), array(), HMCH_SS_VERSION );
		wp_enqueue_script( 'hmch-ss-admin', plugins_url( 'admin/assets/admin.js', HMCH_SS_FILE ), array(), HMCH_SS_VERSION, true );
	}

	/** Badge PRO affiché tant que l'offre payante n'est pas active. */
	private static function pro_badge( $tier ) {
		return ( 'free' !== $tier && ! HMCH_SS_License::is_premium() )
			? ' <span class="hmch-pro">' . esc_html__( 'PRO', 'hackermch-security' ) . '</span>'
			: '';
	}

	/**
	 * En-tête commun : titre, onglets (même navigation que le menu, avec badge PRO)
	 * et messages. Les onglets ne sont qu'une navigation : l'accès est contrôlé
	 * dans render_page().
	 */
	private static function header( $current, $title ) {
		echo '<h1>' . esc_html( $title ) . '</h1>';
		echo '<nav class="nav-tab-wrapper hmch-tabs" aria-label="' . esc_attr__( 'HackerMCH Security sections', 'hackermch-security' ) . '">';
		foreach ( self::pages() as $slug => $page ) {
			list( $label, $tier ) = $page;
			printf(
				'<a href="%1$s" class="nav-tab%2$s"%3$s>%4$s%5$s</a>',
				esc_url( self::url( $slug ) ),
				$slug === $current ? ' nav-tab-active' : '',
				$slug === $current ? ' aria-current="page"' : '',
				esc_html( $label ),
				self::pro_badge( $tier ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- HTML fixe, libellé échappé.
			);
		}
		echo '</nav>';
		self::notices();
	}

	/** Badge de gravité : couleur de statut + libellé texte (jamais la couleur seule). */
	public static function severity_badge( $severity ) {
		$severity = sanitize_key( $severity );
		$labels   = array(
			'critical' => __( 'Critical', 'hackermch-security' ),
			'high'     => __( 'High', 'hackermch-security' ),
			'medium'   => __( 'Medium', 'hackermch-security' ),
			'low'      => __( 'Low', 'hackermch-security' ),
			'info'     => __( 'Info', 'hackermch-security' ),
		);
		$label = $labels[ $severity ] ?? ucfirst( $severity );
		return '<span class="hmch-sev hmch-sev--' . esc_attr( $severity ) . '">' . esc_html( $label ) . '</span>';
	}

	/* ------------------------------------------------------------------ */
	/* Menu                                                                */
	/* ------------------------------------------------------------------ */

	public static function menu() {
		add_menu_page(
			__( 'HackerMCH Security', 'hackermch-security' ),
			__( 'HackerMCH Security', 'hackermch-security' ),
			self::CAP,
			self::PAGE,
			array( __CLASS__, 'render_dashboard' ),
			'dashicons-shield-alt',
			81 // juste après « Réglages » (80)
		);

		$premium = HMCH_SS_License::is_premium();
		foreach ( self::pages() as $slug => $page ) {
			list( $title, $tier ) = $page;
			// Cadenas visuel seulement (payant ET mixte) : l'accès réel est vérifié dans render_page().
			$menu_title = ( 'free' !== $tier && ! $premium )
				? esc_html( $title ) . ' <span class="dashicons dashicons-lock" style="font-size:14px;width:14px;height:14px;vertical-align:text-bottom" aria-hidden="true"></span>'
				: esc_html( $title );
			add_submenu_page(
				self::PAGE,
				$title . ' — ' . __( 'HackerMCH Security', 'hackermch-security' ),
				$menu_title,
				self::CAP,
				$slug,
				self::PAGE === $slug ? array( __CLASS__, 'render_dashboard' ) : array( __CLASS__, 'render_page' )
			);
		}
	}

	/**
	 * Ancienne URL Outils > HackerMCH Security (tools.php?page=hackermch-security) :
	 * redirection vers le nouveau tableau de bord, en gardant le message éventuel.
	 * admin_init s'exécute avant le contrôle d'accès de WordPress, qui sinon
	 * afficherait « Désolé, vous n'avez pas l'autorisation… ».
	 */
	public static function redirect_legacy_url() {
		global $pagenow;
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- simple redirection, aucune action.
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( 'tools.php' !== $pagenow || self::PAGE !== $page ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- affichage seulement.
		$msg = isset( $_GET['hmch_ss_msg'] ) ? sanitize_key( wp_unslash( $_GET['hmch_ss_msg'] ) ) : '';
		wp_safe_redirect( self::url( self::PAGE, $msg ? array( 'hmch_ss_msg' => $msg ) : array() ), 301 );
		exit;
	}

	/** URL d'une page du plugin. */
	public static function url( $slug, array $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => $slug ), $args ), admin_url( 'admin.php' ) );
	}

	/* ------------------------------------------------------------------ */
	/* Actions (admin-post)                                                */
	/* ------------------------------------------------------------------ */

	/** Capacité + nonce, pour chaque action sans exception. */
	private static function guard( $action ) {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'hackermch-security' ), 403 );
		}
		check_admin_referer( $action );
	}

	private static function back( $message, $slug = self::PAGE ) {
		wp_safe_redirect( self::url( $slug, array( 'hmch_ss_msg' => $message ) ) );
		exit;
	}

	public static function handle_scan() {
		self::guard( 'hmch_ss_run_scan' );
		if ( function_exists( 'set_time_limit' ) ) {
			set_time_limit( 120 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions -- scan borné par son propre budget.
		}
		HMCH_SS_Scanner::run();
		// Le rapport s'affiche directement après le scan.
		self::back( 'scanned', 'hmch-report' );
	}

	/** Conservée pour les anciens formulaires ; l'index se met à jour tout seul. */
	public static function handle_refresh() {
		self::guard( 'hmch_ss_refresh_feed' );
		if ( function_exists( 'set_time_limit' ) ) {
			set_time_limit( 300 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions -- téléchargement de l'index.
		}
		self::back( HMCH_SS_Vuln_Feed::refresh() ? 'feed_ok' : 'feed_failed' );
	}

	public static function handle_save() {
		self::guard( 'hmch_ss_save_settings' );
		$settings = HMCH_SS_Settings::all();

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce vérifié par self::guard().
		$min = isset( $_POST['min_severity'] ) ? sanitize_key( wp_unslash( $_POST['min_severity'] ) ) : 'medium';
		if ( in_array( $min, HMCH_SS_Settings::SEVERITIES, true ) ) {
			$settings['min_severity'] = $min;
		}

		HMCH_SS_Settings::save( $settings );
		self::back( 'saved', 'hmch-settings' );
	}

	/** Export CSV du dernier rapport (gratuit). */
	public static function handle_export_csv() {
		self::guard( 'hmch_ss_export_csv' );
		$report = HMCH_SS_Scanner::last_report();
		if ( null === $report ) {
			self::back( 'no_report', 'hmch-report' );
		}
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="hackermch-security-' . gmdate( 'Y-m-d', (int) $report['finished_at'] ) . '.csv"' );
		header( 'X-Content-Type-Options: nosniff' );
		echo "\xEF\xBB\xBF"; // BOM : Excel lit l'UTF-8 correctement.
		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- flux de sortie, pas un fichier.
		fputcsv( $out, array( 'severity', 'source', 'id', 'title', 'location', 'evidence', 'fix', 'reference' ) );
		foreach ( $report['findings'] as $f ) {
			$row = array( $f['severity'], $f['source'], $f['id'], $f['title'], $f['location'], $f['evidence'], $f['fix'], $f['reference'] );
			fputcsv( $out, array_map( array( __CLASS__, 'csv_cell' ), $row ) );
		}
		exit;
	}

	/**
	 * Neutralise l'injection de formule dans Excel/LibreOffice : une cellule qui
	 * commence par = + - @ (ou tabulation / retour) est préfixée d'une apostrophe.
	 * Les preuves du rapport viennent du code et des réponses HTTP scannés.
	 */
	public static function csv_cell( $value ) {
		$value = (string) $value;
		return ( '' !== $value && false !== strpos( "=+-@\t\r", $value[0] ) ) ? "'" . $value : $value;
	}

	/* ------------------------------------------------------------------ */
	/* Pages                                                               */
	/* ------------------------------------------------------------------ */

	/** Routeur des sous-pages ; le contrôle payant est fait ICI, côté serveur. */
	public static function render_page() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- navigation.
		$slug  = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		$pages = self::pages();
		if ( ! isset( $pages[ $slug ] ) ) {
			return;
		}
		list( $title, $tier ) = $pages[ $slug ];

		echo '<div class="wrap">';
		self::header( $slug, $title );

		if ( 'premium' === $tier && ! HMCH_SS_License::is_premium() ) {
			self::render_upsell( $slug, $title );
		} else {
			switch ( $slug ) {
				case 'hmch-report':
					self::render_report_page();
					break;
				case 'hmch-history':
					self::render_history_page();
					break;
				case 'hmch-settings':
					self::render_settings_page();
					break;
				case 'hmch-license':
					self::render_license_page();
					break;
				default:
					self::render_premium_slot( $slug );
			}
		}
		echo '</div>';
	}

	private static function notices() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- affichage seulement.
		$msg     = isset( $_GET['hmch_ss_msg'] ) ? sanitize_key( wp_unslash( $_GET['hmch_ss_msg'] ) ) : '';
		$notices = array(
			'scanned'         => array( 'success', __( 'Scan finished.', 'hackermch-security' ) ),
			'saved'           => array( 'success', __( 'Settings saved.', 'hackermch-security' ) ),
			'feed_ok'         => array( 'success', __( 'Vulnerability index updated.', 'hackermch-security' ) ),
			'feed_failed'     => array( 'error', __( 'Vulnerability index update failed: see the status below.', 'hackermch-security' ) ),
			'no_report'       => array( 'warning', __( 'Run a scan first.', 'hackermch-security' ) ),
			'alert_ok'        => array( 'success', __( 'Test alert sent.', 'hackermch-security' ) ),
			'alert_failed'    => array( 'error', __( 'Test alert failed: check the email address or the webhook URL.', 'hackermch-security' ) ),
		);
		if ( isset( $notices[ $msg ] ) ) {
			printf(
				'<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>',
				esc_attr( $notices[ $msg ][0] ),
				esc_html( $notices[ $msg ][1] )
			);
		}
	}

	/** Tableau de bord : synthèse, bouton de scan, état de l'index. */
	public static function render_dashboard() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		$report = HMCH_SS_Scanner::last_report();
		$feed   = HMCH_SS_Vuln_Feed::status();
		?>
		<div class="wrap">
			<?php self::header( self::PAGE, __( 'HackerMCH Security', 'hackermch-security' ) ); ?>
			<p><?php esc_html_e( 'Audits this site only: its own URLs, the code in wp-content and the versions installed here. No other domain is scanned; the only other requests are the daily download of the vulnerability index and the wordpress.org lookup of installed plugins and themes (update status, abandoned or closed).', 'hackermch-security' ); ?></p>

			<?php self::scan_button(); ?>

			<?php if ( null === $report ) : ?>
				<p><?php esc_html_e( 'No scan yet.', 'hackermch-security' ); ?></p>
			<?php else : ?>
				<?php self::render_charts( $report ); ?>
				<?php self::render_summary( $report ); ?>
				<p><a class="button" href="<?php echo esc_url( self::url( 'hmch-report' ) ); ?>"><?php esc_html_e( 'Open the full report', 'hackermch-security' ); ?></a></p>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Vulnerability index (CVE List)', 'hackermch-security' ); ?></h2>
			<p>
				<?php
				if ( ! empty( $feed['updated_at'] ) ) {
					/* translators: 1: download date, 2: build date of the index, 3: number of CVEs, 4: number of components */
					echo esc_html( sprintf( __( 'Downloaded %1$s (index built %2$s) — %3$d CVEs on %4$d plugins, themes and core.', 'hackermch-security' ), wp_date( 'Y-m-d H:i', (int) $feed['updated_at'] ), (string) $feed['generated_at'], (int) $feed['records'], (int) $feed['components'] ) );
				} else {
					esc_html_e( 'Never downloaded.', 'hackermch-security' );
				}
				if ( isset( $feed['ok'] ) && ! $feed['ok'] && ! empty( $feed['message'] ) ) {
					echo '<br /><strong>' . esc_html__( 'Last attempt failed:', 'hackermch-security' ) . '</strong> ' . esc_html( $feed['message'] );
				}
				?>
			</p>
			<p class="description"><?php esc_html_e( 'Updated automatically twice a day and before each scan.', 'hackermch-security' ); ?></p>
			<p class="description"><?php esc_html_e( 'Vulnerability data: CVE® List (cve.org). CVE is a registered trademark of The MITRE Corporation.', 'hackermch-security' ); ?></p>
		</div>
		<?php
	}

	/** Bouton de scan + barre de progression (affichée par admin.js). */
	private static function scan_button() {
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="hmch-scan-form" style="margin:1em 0 .5em">
			<input type="hidden" name="action" value="hmch_ss_run_scan" />
			<?php wp_nonce_field( 'hmch_ss_run_scan' ); ?>
			<?php submit_button( __( 'Run a scan now', 'hackermch-security' ), 'primary', 'submit', false); ?>
		</form>
		<div class="hmch-progress" role="status" aria-live="polite">
			<div class="hmch-progress__track"></div>
			<p class="description"><?php esc_html_e( 'Scan running: HTTP checks, code, known vulnerabilities, updates. This usually takes 20 to 60 seconds; keep this page open.', 'hackermch-security' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Graphiques du tableau de bord, en HTML/CSS (aucune librairie) :
	 * - score de santé en grand chiffre + jauge (couleur de statut ET libellé) ;
	 * - une tuile par gravité (badge coloré + nombre) ;
	 * - barres horizontales « alertes par source » (une seule série, une teinte).
	 * Chaque valeur est aussi écrite en texte : rien ne repose sur la couleur seule.
	 */
	private static function render_charts( $report ) {
		$h       = HMCH_SS_Scanner::health_score( $report['findings'] );
		$labels  = array(
			'good'     => array( 'yes-alt', __( 'Good', 'hackermch-security' ) ),
			'warning'  => array( 'warning', __( 'Needs attention', 'hackermch-security' ) ),
			'serious'  => array( 'warning', __( 'At risk', 'hackermch-security' ) ),
			'critical' => array( 'dismiss', __( 'Critical', 'hackermch-security' ) ),
		);
		$sources = array(
			'vuln'   => __( 'Known vulnerabilities', 'hackermch-security' ),
			'update' => __( 'Updates & components', 'hackermch-security' ),
			'http'   => __( 'HTTP', 'hackermch-security' ),
			'code'   => __( 'Code', 'hackermch-security' ),
		);
		$by_source = array();
		foreach ( $sources as $key => $label ) {
			$by_source[ $key ] = count( wp_list_filter( $report['findings'], array( 'source' => $key ) ) );
		}
		$max = max( 1, max( $by_source ) );
		?>
		<div class="hmch-cards">
			<div class="hmch-card hmch-score">
				<h3><?php esc_html_e( 'Site health score', 'hackermch-security' ); ?></h3>
				<div class="hmch-score__value"><?php echo esc_html( (string) $h['score'] ); ?><small> / 100</small></div>
				<div class="hmch-score__label">
					<span class="dashicons dashicons-<?php echo esc_attr( $labels[ $h['status'] ][0] ); ?>" aria-hidden="true"></span>
					<?php
					/* translators: 1: grade letter, 2: status label */
					echo esc_html( sprintf( __( 'Grade %1$s — %2$s', 'hackermch-security' ), $h['grade'], $labels[ $h['status'] ][1] ) );
					?>
				</div>
				<div class="hmch-meter" role="img" aria-label="<?php echo esc_attr( sprintf( /* translators: %d: score */ __( 'Score %d out of 100', 'hackermch-security' ), $h['score'] ) ); ?>">
					<span class="hmch-status--<?php echo esc_attr( $h['status'] ); ?>" style="width:<?php echo (int) $h['score']; ?>%"></span>
				</div>
			</div>
			<?php foreach ( array( 'critical', 'high', 'medium', 'low' ) as $sev ) : ?>
				<div class="hmch-card">
					<h3><?php echo self::severity_badge( $sev ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- échappé dans severity_badge(). ?></h3>
					<div class="hmch-kpi__value"><?php echo esc_html( (string) $h['counts'][ $sev ] ); ?></div>
				</div>
			<?php endforeach; ?>
		</div>

		<h2><?php esc_html_e( 'Findings by source', 'hackermch-security' ); ?></h2>
		<ul class="hmch-bars">
			<?php foreach ( $sources as $key => $label ) : ?>
				<li title="<?php echo esc_attr( $label . ' : ' . $by_source[ $key ] ); ?>">
					<a href="<?php echo esc_url( self::url( 'hmch-report', array( 'source' => $key ) ) ); ?>"><?php echo esc_html( $label ); ?></a>
					<span class="hmch-bars__track"><span class="hmch-bars__fill" style="width:<?php echo (int) round( 100 * $by_source[ $key ] / $max ); ?>%"></span></span>
					<span class="hmch-bars__value"><?php echo esc_html( (string) $by_source[ $key ] ); ?></span>
				</li>
			<?php endforeach; ?>
		</ul>
		<?php
	}

	/** Rapport complet, filtrable par source, avec export CSV. */
	private static function render_report_page() {
		$report = HMCH_SS_Scanner::last_report();
		self::scan_button();
		if ( null === $report ) {
			echo '<p>' . esc_html__( 'No scan yet.', 'hackermch-security' ) . '</p>';
			return;
		}

		$sources = array(
			''       => __( 'All', 'hackermch-security' ),
			'vuln'   => __( 'Known vulnerabilities', 'hackermch-security' ),
			'update' => __( 'Updates & components', 'hackermch-security' ),
			'http'   => __( 'HTTP', 'hackermch-security' ),
			'code'   => __( 'Code', 'hackermch-security' ),
		);
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- filtre d'affichage.
		$source = isset( $_GET['source'] ) ? sanitize_key( wp_unslash( $_GET['source'] ) ) : '';
		$source = isset( $sources[ $source ] ) ? $source : '';

		echo '<ul class="subsubsub">';
		$links = array();
		foreach ( $sources as $key => $label ) {
			$count   = '' === $key ? count( $report['findings'] ) : count( wp_list_filter( $report['findings'], array( 'source' => $key ) ) );
			$links[] = sprintf(
				'<li><a href="%1$s"%2$s>%3$s <span class="count">(%4$d)</span></a></li>',
				esc_url( self::url( 'hmch-report', '' === $key ? array() : array( 'source' => $key ) ) ),
				$key === $source ? ' class="current" aria-current="page"' : '',
				esc_html( $label ),
				(int) $count
			);
		}
		echo implode( ' | ', $links ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- éléments échappés ci-dessus.
		echo '</ul><br class="clear" />';

		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:.5em 0">
			<input type="hidden" name="action" value="hmch_ss_export_csv" />
			<?php wp_nonce_field( 'hmch_ss_export_csv' ); ?>
			<?php submit_button( __( 'Export CSV', 'hackermch-security' ), 'secondary', 'submit', false ); ?>
		</form>
		<?php

		if ( '' !== $source ) {
			$report['findings'] = array_values( wp_list_filter( $report['findings'], array( 'source' => $source ) ) );
		}
		self::render_report( $report );
	}

	/** Historique : gratuit = dernier scan ; complet avec l'offre payante. */
	private static function render_history_page() {
		if ( HMCH_SS_License::is_premium() ) {
			self::render_premium_slot( 'hmch-history' );
			return;
		}
		$report = HMCH_SS_Scanner::last_report();
		if ( null === $report ) {
			echo '<p>' . esc_html__( 'No scan yet.', 'hackermch-security' ) . '</p>';
		} else {
			echo '<h2>' . esc_html__( 'Last scan', 'hackermch-security' ) . '</h2>';
			self::render_summary( $report );
		}
		self::render_upsell_box(
			__( 'Keep 90 days of scans and see what is new or fixed since the previous scan.', 'hackermch-security' )
		);
	}

	private static function render_settings_page() {
		$settings = HMCH_SS_Settings::all();
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="hmch_ss_save_settings" />
			<?php wp_nonce_field( 'hmch_ss_save_settings' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="hmch-ss-min-severity"><?php esc_html_e( 'Minimum severity reported', 'hackermch-security' ); ?></label></th>
					<td>
						<select id="hmch-ss-min-severity" name="min_severity">
							<?php foreach ( HMCH_SS_Settings::SEVERITIES as $sev ) : ?>
								<option value="<?php echo esc_attr( $sev ); ?>" <?php selected( $settings['min_severity'], $sev ); ?>><?php echo esc_html( ucfirst( $sev ) ); ?></option>
							<?php endforeach; ?>
						</select>
					</td>
				</tr>
			</table>
			<?php submit_button( __( 'Save settings', 'hackermch-security' ) ); ?>
		</form>
		<?php
	}

	/**
	 * Page Licence : offre courante et liens vers les pages Freemius (achat, compte,
	 * saisie de clé, factures, désactivation). La clé est gérée par le SDK Freemius.
	 */
	private static function render_license_page() {
		?>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Current plan', 'hackermch-security' ); ?></th>
				<td><strong><?php echo esc_html( HMCH_SS_License::status_label() ); ?></strong></td>
			</tr>
		</table>
		<?php if ( ! HMCH_SS_License::is_configured() ) : ?>
			<div class="notice notice-info inline"><p><?php esc_html_e( 'The Pro offer is not open yet. Every security check of the free version is already active.', 'hackermch-security' ); ?></p></div>
		<?php else : ?>
			<p>
				<?php if ( ! HMCH_SS_License::is_premium() ) : ?>
					<a class="button button-primary" href="<?php echo esc_url( HMCH_SS_License::upgrade_url() ); ?>"><?php esc_html_e( 'Upgrade to Pro', 'hackermch-security' ); ?></a>
				<?php endif; ?>
				<a class="button" href="<?php echo esc_url( HMCH_SS_License::account_url() ); ?>"><?php esc_html_e( 'Account, licence key and invoices', 'hackermch-security' ); ?></a>
			</p>
		<?php endif; ?>
		<p class="description"><?php esc_html_e( 'Payments, VAT, licences and Pro updates are handled by Freemius (merchant of record).', 'hackermch-security' ); ?></p>
		<?php
	}

	/**
	 * Emplacement d'une page payante : rempli par l'extension Pro. Sans elle, on
	 * le dit clairement plutôt que d'afficher une page vide.
	 */
	private static function render_premium_slot( $slug ) {
		if ( has_action( 'hmch_ss_render_page_' . $slug ) ) {
			do_action( 'hmch_ss_render_page_' . $slug );
			return;
		}
		echo '<div class="notice notice-info inline"><p>' . esc_html__( 'Your licence is active. Install the Pro version from Account (or from the link in your purchase email) to use this page.', 'hackermch-security' ) . '</p></div>';
	}

	/** Page d'upsell d'une entrée payante. */
	private static function render_upsell( $slug, $title ) {
		$pitch = array(
			'hmch-schedule' => array(
				__( 'Daily or weekly scans without opening wp-admin.', 'hackermch-security' ),
				__( 'Email or webhook (Slack, Teams) alert when a new CVE affects a plugin installed here.', 'hackermch-security' ),
				__( 'Alert when a file appears in wp-content or the site starts exposing a sensitive file.', 'hackermch-security' ),
			),
			'hmch-exports'  => array(
				__( 'PDF report with your logo, ready to send to a client.', 'hackermch-security' ),
				__( 'Summary for non-technical readers, plus the full technical list.', 'hackermch-security' ),
			),
		);
		echo '<p><span class="dashicons dashicons-lock" aria-hidden="true"></span> ' . esc_html( sprintf( /* translators: %s: feature name */ __( '%s is part of HackerMCH Security Pro.', 'hackermch-security' ), $title ) ) . '</p>';
		if ( isset( $pitch[ $slug ] ) ) {
			echo '<ul style="list-style:disc;margin-left:1.5em">';
			foreach ( $pitch[ $slug ] as $line ) {
				echo '<li>' . esc_html( $line ) . '</li>';
			}
			echo '</ul>';
		}
		self::render_upsell_box( '' );
	}

	private static function render_upsell_box( $lead ) {
		?>
		<?php
		// Arguments affichés sur la carte, cochés en vert.
		$perks = array(
			__( 'Scheduled scans and alerts', 'hackermch-security' ),
			__( '90-day history: new and fixed issues', 'hackermch-security' ),
			__( 'PDF reports for your clients', 'hackermch-security' ),
		);
		$ready = HMCH_SS_License::is_configured();
		?>
		<div class="hmch-upsell">
			<div class="hmch-upsell__head">
				<span class="dashicons dashicons-shield-alt" aria-hidden="true"></span>
				<strong><?php esc_html_e( 'HackerMCH Security Pro', 'hackermch-security' ); ?></strong>
			</div>
			<div class="hmch-upsell__body">
				<?php if ( '' !== $lead ) : ?>
					<p class="hmch-upsell__lead"><?php echo esc_html( $lead ); ?></p>
				<?php endif; ?>
				<ul class="hmch-upsell__perks">
					<?php foreach ( $perks as $perk ) : ?>
						<li><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span><?php echo esc_html( $perk ); ?></li>
					<?php endforeach; ?>
				</ul>
				<p class="hmch-upsell__price">
					<span class="hmch-upsell__amount"><?php echo esc_html( HMCH_SS_License::price_label() ); ?></span>
					<span class="hmch-upsell__note"><?php esc_html_e( 'Excl. VAT. Licences for 1, 5 or 20 sites. Vulnerability detection stays free.', 'hackermch-security' ); ?></span>
				</p>
				<p class="hmch-upsell__actions">
					<?php if ( $ready ) : ?>
						<a class="button button-primary button-hero" href="<?php echo esc_url( HMCH_SS_License::upgrade_url() ); ?>"><?php esc_html_e( 'Upgrade to Pro', 'hackermch-security' ); ?></a>
					<?php else : ?>
						<span class="hmch-upsell__soon"><?php esc_html_e( 'Available soon', 'hackermch-security' ); ?></span>
					<?php endif; ?>
				</p>
			</div>
		</div>
		<?php
	}

	/* ------------------------------------------------------------------ */
	/* Rendu du rapport (inchangé)                                         */
	/* ------------------------------------------------------------------ */

	private static function render_summary( $report ) {
		$counts = array_fill_keys( array_reverse( HMCH_SS_Settings::SEVERITIES ), 0 );
		foreach ( $report['findings'] as $f ) {
			if ( isset( $counts[ $f['severity'] ] ) ) {
				$counts[ $f['severity'] ]++;
			}
		}
		$parts = array();
		foreach ( $counts as $sev => $n ) {
			if ( $n > 0 ) {
				$parts[] = $n . ' ' . $sev;
			}
		}
		?>
		<p>
			<?php
			echo esc_html(
				sprintf(
					/* translators: 1: date, 2: duration in seconds, 3: severity summary, 4: minimum severity */
					__( '%1$s — %2$ss — %3$s (minimum severity: %4$s)', 'hackermch-security' ),
					wp_date( 'Y-m-d H:i', (int) $report['finished_at'] ),
					$report['duration_s'],
					$parts ? implode( ', ', $parts ) : __( 'no finding', 'hackermch-security' ),
					$report['min_severity']
				)
			);
			if ( isset( $report['stats']['files_scanned'] ) ) {
				/* translators: 1: files scanned, 2: files skipped */
				echo '<br />' . esc_html( sprintf( __( 'Code scan: %1$d files read, %2$d skipped (too large or unreadable).', 'hackermch-security' ), (int) $report['stats']['files_scanned'], (int) $report['stats']['files_skipped'] ) );
			}
			?>
		</p>
		<?php if ( ! empty( $report['errors'] ) ) : ?>
			<div class="notice notice-warning inline"><ul>
				<?php foreach ( $report['errors'] as $e ) : ?>
					<li><?php echo esc_html( $e ); ?></li>
				<?php endforeach; ?>
			</ul></div>
		<?php endif; ?>
		<?php
	}

	private static function render_report( $report ) {
		self::render_summary( $report );
		?>
		<?php if ( $report['findings'] ) : ?>
			<table class="widefat striped">
				<thead><tr>
					<th><?php esc_html_e( 'Severity', 'hackermch-security' ); ?></th>
					<th><?php esc_html_e( 'Finding', 'hackermch-security' ); ?></th>
					<th><?php esc_html_e( 'Where', 'hackermch-security' ); ?></th>
					<th><?php esc_html_e( 'Evidence', 'hackermch-security' ); ?></th>
					<th><?php esc_html_e( 'How to fix', 'hackermch-security' ); ?></th>
				</tr></thead>
				<tbody>
				<?php foreach ( $report['findings'] as $f ) : ?>
					<tr>
						<td><?php echo self::severity_badge( $f['severity'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- échappé dans severity_badge(). ?><br /><small><?php echo esc_html( $f['source'] ); ?></small></td>
						<td>
							<?php echo esc_html( $f['title'] ); ?><br /><code><?php echo esc_html( $f['id'] ); ?></code>
							<?php if ( '' !== $f['reference'] ) : ?>
								<br /><a href="<?php echo esc_url( $f['reference'] ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Advisory', 'hackermch-security' ); ?></a>
							<?php endif; ?>
							<?php if ( ! empty( $f['details'] ) ) : ?>
								<ul style="margin:.5em 0 0 1.2em;list-style:disc">
								<?php foreach ( $f['details'] as $d ) : ?>
									<li>
										<?php echo self::severity_badge( $d['severity'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- échappé dans severity_badge(). ?>
										<?php if ( '' !== $d['reference'] ) : ?>
											<a href="<?php echo esc_url( $d['reference'] ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( $d['id'] ); ?></a>
										<?php else : ?>
											<?php echo esc_html( $d['id'] ); ?>
										<?php endif; ?>
										— <?php echo esc_html( $d['title'] ); ?>
									</li>
								<?php endforeach; ?>
								</ul>
							<?php endif; ?>
						</td>
						<td><code><?php echo esc_html( $f['location'] ); ?></code></td>
						<td><code><?php echo esc_html( $f['evidence'] ); ?></code></td>
						<td><?php echo esc_html( $f['fix'] ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
		<?php
	}
}
