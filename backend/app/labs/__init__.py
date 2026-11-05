"""
Importing this package registers every lab via the @register decorator.
Add new lab modules here so the core discovers them. (See ADDING_LABS.md.)
"""
from . import (  # noqa: F401
    # --- foundation set ---
    cmdi_export,
    idor_orders,
    jwt_confusion,
    logic_coupon_race,
    sqli_login,
    ssrf_webhook,
    stored_xss_reviews,
    # --- wave 2 ---
    cors_misconfig,
    graphql_api,
    host_header_reset,
    mass_assignment_profile,
    nosqli_login,
    ssti_notifications,
    xxe_invoice,
    # --- wave 3: proxy-seam (run on the separate 'desync' service) ---
    desync_catalog,
    # --- wave 4: deserialization + prototype pollution ---
    insecure_deser_cart,
    protopollution_catalog,  # runs on the separate 'protopollution' node service
    # --- wave 5: client-side, auth and business-logic expansion ---
    api_version_bypass,
    blind_sqli,
    clickjacking_frame,
    csrf_email_change,
    graphql_mutation_authz,
    jwt_weak_secret,
    open_redirect,
    otp_bruteforce,
    path_traversal,
    price_manipulation,
    ssrf_filter_bypass,
    weak_reset_token,
)
