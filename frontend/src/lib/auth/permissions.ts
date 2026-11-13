// Effective-permission checks for display decisions in the UI.
//
// The backend computes the permission list server-side on every /auth/me
// request and remains the sole authority: this helper only decides what the
// interface may show. It fails closed in every uncertain case, so an absent,
// unknown or malformed permission never reveals an action the API would
// reject.

/**
 * Reports whether a user's effective permissions include `permission`.
 * Anything other than an explicit list containing the permission is false.
 */
export function hasPermission(
	user: { permissions?: string[] } | null | undefined,
	permission: string
): boolean {
	return user?.permissions?.includes(permission) ?? false;
}
