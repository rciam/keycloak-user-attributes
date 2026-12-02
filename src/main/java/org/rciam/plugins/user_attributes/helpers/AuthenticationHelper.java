package org.rciam.plugins.user_attributes.helpers;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.AdminRoot;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.AdminPermissions;

public class AuthenticationHelper {

    private final KeycloakSession session;

    public AuthenticationHelper(KeycloakSession session) {
        this.session = session;
    }

    /**
     * Authenticates an admin request the same way as the Admin REST API, including
     * the {@code kc-admin-api} audience and scope checks introduced in Keycloak 26.6.8
     * (CVE-2026-19688).
     * <p>
     * Clients / service accounts that call this SPI must have the {@code kc-admin-api}
     * client scope assigned (default or optional), same as for the Admin REST API.
     */
    public AdminPermissionEvaluator authenticateRealmAdminRequest() {
        AdminAuth adminAuth = AdminRoot.authenticateRealmAdminRequest(session);
        return AdminPermissions.evaluator(session, adminAuth.getRealm(), adminAuth);
    }

}
