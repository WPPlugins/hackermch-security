<?php

/**
 * Licence de l'offre payante, via Freemius (vendeur officiel : encaissement, TVA
 * européenne, factures, clés de licence et mises à jour de l'extension Pro).
 *
 * Toute la dépendance au prestataire est isolée ici : le reste du plugin n'appelle
 * que is_premium(), upgrade_url(), account_url() et status_label().
 *
 * Tant que Freemius n'est pas configuré (identifiants vides ou SDK absent), le
 * plugin fonctionne en gratuit, sans erreur et sans aucun appel réseau.
 *
 * Configuration (2026-12-14) : produit Freemius 49028, plans Free + Pro (58 € / an,
 * 1 site), modèle freemium (version Pro générée et livrée par Freemius).
 * SDK officiel 2.13.5 (github.com/Freemius/wordpress-sdk) copié dans vendor/freemius/ (exigé par le scan wordpress.org).
 * La clé publique n'est pas un secret ; la clé secrète (sk_…) ne doit jamais
 * figurer dans le code.
 * L'opt-in de télémétrie Freemius reste facultatif : le scan est 100 % local.
 *
 * Sécurité : is_premium() s'appuie sur can_use_premium_code() du SDK, qui vérifie
 * côté serveur WordPress une licence synchronisée avec Freemius (revalidation
 * périodique gérée par le SDK). Chaque point d'entrée payant l'appelle.
 *
 * @package HackerMCH_Security
 */
if ( !defined( 'ABSPATH' ) ) {
    exit;
}
final class HMCH_SS_License {
    /** Identifiants Freemius (tableau de bord Freemius > produit > Settings > Keys). */
    const FS_ID = '49028';

    const FS_PUBLIC_KEY = 'pk_3d81c6372ca254fe8e681a367eed2';

    /** Prix affiché sur les pages d'upsell (TTC : Freemius gère la TVA). */
    const PRICE_LABEL = '59 €';

    /** Prix affiché, traduisible (ex. « 58 € / an »). */
    public static function price_label() {
        /* translators: %s: price, e.g. 58 € */
        return sprintf( __( 'From %s / year', 'hackermch-security' ), self::PRICE_LABEL );
    }

    /** Instance du SDK, ou null si Freemius n'est pas configuré. */
    private static $fs = null;

    public static function init() {
        if ( !self::can_load() ) {
            return;
        }
        require_once HMCH_SS_DIR . 'vendor/freemius/start.php';
        self::$fs = fs_dynamic_init( array(
            'id'               => self::FS_ID,
            'slug'             => 'hackermch-security',
            'type'             => 'plugin',
            'public_key'       => self::FS_PUBLIC_KEY,
            'is_premium'       => false,
            'premium_suffix'   => 'Pro',
            'has_addons'       => false,
            'has_paid_plans'   => true,
            'is_org_compliant' => true,
            'menu'             => array(
                'slug'       => 'hackermch-security',
                'first-path' => 'admin.php?page=hackermch-security',
                'support'    => false,
                'contact'    => false,
            ),
            'is_live'          => true,
        ) );
        // Nettoyage à la désinstallation (remplace uninstall.php, voir HMCH_SS_Cleanup).
        self::$fs->add_action( 'after_uninstall', array('HMCH_SS_Cleanup', 'run') );
        // Icône des écrans Freemius (prix, connexion) : sinon icône générique tant que le plugin n'est pas sur wordpress.org.
        self::$fs->add_filter( 'plugin_icon', array(__CLASS__, 'icon_path') );
        // Version gratuite : pas de page Compte (saisie de clé). La licence s'utilise dans la version Pro.
        self::$fs->add_filter(
            'is_submenu_visible',
            array(__CLASS__, 'submenu_visible'),
            10,
            2
        );
        do_action( 'hmch_ss_fs_loaded', self::$fs );
        // point d'accroche pour l'extension Pro
    }

    /** Le SDK peut être chargé : identifiants renseignés ET fichiers du SDK présents. */
    private static function can_load() {
        return '' !== self::FS_ID && '' !== self::FS_PUBLIC_KEY && file_exists( HMCH_SS_DIR . 'vendor/freemius/start.php' );
    }

    /** L'offre Pro est ouverte : le SDK Freemius est effectivement chargé. */
    public static function is_configured() {
        return null !== self::$fs;
    }

    /** Instance du SDK (pour l'extension Pro), ou null. */
    public static function fs() {
        return self::$fs;
    }

    /** Filtre Freemius is_submenu_visible : page Compte masquée dans la version gratuite. */
    public static function submenu_visible( $visible, $id ) {
        return ( 'account' === $id ? self::is_pro_build() : $visible );
    }

    /** Chemin local de l'icône (filtre Freemius plugin_icon). */
    public static function icon_path() {
        return HMCH_SS_DIR . 'admin/assets/icon.png';
    }

    /**
     * Seule source de vérité de l'offre payante, vérifiée côté serveur.
     * Le filtre ne peut que RESTREINDRE (&&), jamais débloquer.
     */
    public static function is_premium() {
        // La version gratuite (wordpress.org) ne débloque jamais rien, même avec une licence :
        // seule la version Pro, plugin distinct livré par Freemius, active les fonctions payantes.
        $ok = self::is_pro_build() && self::$fs->can_use_premium_code();
        return $ok && (bool) apply_filters( 'hmch_ss_is_premium', true );
    }

    /** Code de la version Pro (is_premium => true), pas la version gratuite générée par Freemius. */
    public static function is_pro_build() {
        return null !== self::$fs && self::$fs->is_premium();
    }

    /** Page d'achat / de choix d'offre (générée par Freemius dans l'admin). */
    public static function upgrade_url() {
        return ( null !== self::$fs ? self::$fs->get_upgrade_url() : '' );
    }

    /** Page « Compte » Freemius : licence, factures, désactivation sur ce site. */
    public static function account_url() {
        return ( null !== self::$fs ? self::$fs->get_account_url() : '' );
    }

    /** Libellé de l'offre courante. */
    public static function status_label() {
        if ( null === self::$fs ) {
            return __( 'Free', 'hackermch-security' );
        }
        if ( self::is_premium() ) {
            $plan = self::$fs->get_plan();
            return ( $plan && !empty( $plan->title ) ? (string) $plan->title : __( 'Pro', 'hackermch-security' ) );
        }
        return __( 'Free', 'hackermch-security' );
    }

}
