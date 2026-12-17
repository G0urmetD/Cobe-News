import "i18next"

// The texts are not typed resources (keys are plain strings, the parity test checks DE/EN): the v26 types of t(), so a
// t() fits the small "(key, options?) => string" helpers in lib/ – i18next 27 turned strictInterpolationChecks on.
declare module "i18next" {
  interface CustomTypeOptions {
    strictInterpolationChecks: false
  }
}
