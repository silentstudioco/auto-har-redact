// Public commercial & distribution endpoints for Silent Software Local HAR & Config Sanitizer.
// Update PAYHIP_CHECKOUT_URL once the Payhip + Stripe 29 EUR product page is published.

export const BRAND_NAME = "Silent Software";
export const PRODUCT_TITLE = "Local HAR & Config Sanitizer";
export const SUPPORT_EMAIL = "silentstudiopress@gmail.com";
export const PUBLIC_SITE_URL = "https://silentstudioco.github.io/auto-har-redact/";
export const PRIVACY_POLICY_URL = "https://silentstudioco.github.io/auto-har-redact/privacy/";
export const GITHUB_SHOWCASE_URL = "https://github.com/silentstudioco/auto-har-redact";
export const GITHUB_RELEASES_URL = "https://github.com/silentstudioco/auto-har-redact/releases/latest";

export const PRO_PRICE_EUR = 29;
export const PAYHIP_CHECKOUT_URL = "";

export const DIRECT_PRO_ORDER_MAILTO =
  "mailto:silentstudiopress@gmail.com?subject=Local%20HAR%20%26%20Config%20Sanitizer%20PRO%20v1.x%20License%20(29%20EUR)" +
  "&body=Hello%20Silent%20Software%20team%2C%0A%0APlease%20send%20a%2029%20EUR%20Stripe%2FPayhip%20checkout%20link%20(or%20company%20invoice)%20for%20a%20PRO%20v1.x%20offline%20SILENTP1%20license%20key.%0A%0AThank%20you!";

export function getPrimaryProCheckoutHref() {
  const trimmed = String(PAYHIP_CHECKOUT_URL || "").trim();
  return trimmed || DIRECT_PRO_ORDER_MAILTO;
}

export function getPrimaryProCtaLabel() {
  const trimmed = String(PAYHIP_CHECKOUT_URL || "").trim();
  return trimmed
    ? `Buy PRO v1.x Key (${PRO_PRICE_EUR} EUR One-Time)`
    : `Order PRO v1.x Key (${PRO_PRICE_EUR} EUR One-Time)`;
}
