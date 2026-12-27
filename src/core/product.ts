declare const __AGMG_VERSION__: string; // replaced by scripts/build.mjs with the version of package.json

export const VERSION: string = __AGMG_VERSION__;

/** Live Stripe payment links. package.json and README.md repeat them; test/release.test.mjs keeps them equal. */
export const CHECKOUT_PRO_URL = 'https://buy.stripe.com/4gMeVc7VqdCz8Hp7zj2cg0h';
export const CHECKOUT_TEAM_URL = 'https://buy.stripe.com/00weVc8Zubur6zh9Hr2cg0i';

/** Command-line package attached to the GitHub release of this version. */
export const CLI_PACKAGE_URL = `https://github.com/yannabadie/agentrules-mcp-guard/releases/download/v${VERSION}/agentrules-mcp-guard-${VERSION}.tgz`;
