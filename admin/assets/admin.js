/*
 * HackerMCH Security : pendant un scan (requête POST synchrone, ~20–60 s), on
 * désactive le bouton et on affiche une barre de progression indéterminée.
 * Aucune donnée n'est envoyée ici : le formulaire part normalement vers admin-post.php.
 */
( function () {
	'use strict';
	document.addEventListener( 'submit', function ( e ) {
		var form = e.target;
		if ( ! form.matches || ! form.matches( '.hmch-scan-form' ) ) {
			return;
		}
		var button = form.querySelector( '[type="submit"]' );
		if ( button ) {
			// Désactivé au tour suivant : le bouton doit d'abord partir avec le formulaire.
			window.setTimeout( function () {
				button.disabled = true;
			}, 0 );
		}
		var progress = document.querySelector( '.hmch-progress' );
		if ( progress ) {
			progress.classList.add( 'is-active' );
			progress.setAttribute( 'aria-busy', 'true' );
		}
	} );
}() );
