# Styling the forms

Three levels, to be used in this order. Each is a stable, tested contract.

## 1. Variables

Set any of these on the form (`className`), or on any ancestor, down to `:root`:

| Variable | Default (light, dark) | What it colours or sizes |
|---|---|---|
| `--ack-color-bg` | `#ffffff`, `#17191e` | the form's surface |
| `--ack-color-text` | `#1a1d23`, `#eceef2` | text |
| `--ack-color-muted` | `#566070`, `#a7b0be` | descriptions, hints, unmet rules |
| `--ack-color-border` | `#868e9c`, `#727b8a` | field borders, and the form's own at 45% |
| `--ack-color-input-bg` | `#ffffff`, `#0f1115` | fields |
| `--ack-color-primary` | `#1d5bd8`, `#8ab4ff` | the button, links, the show/hide control |
| `--ack-color-on-primary` | `#ffffff`, `#0b1220` | text on the button |
| `--ack-color-danger` | `#b3261e`, `#ff8a80` | errors |
| `--ack-color-success` | `#1b6e3c`, `#7ddc9f` | confirmations, met rules |
| `--ack-color-focus` | the primary colour | the focus ring |
| `--ack-font-family` | the system UI font | |
| `--ack-font-size` | `1rem` | everything scales from it |
| `--ack-radius` | `0.5rem` | fields and buttons; the form's is 1.5 times it |
| `--ack-space` | `0.25rem` | the unit every gap and padding is a multiple of |
| `--ack-control-height` | `2.75rem` | fields and buttons |
| `--ack-max-width` | `24rem` | the form |
| `--ack-padding` | `clamp(1rem, 5vw, 1.5rem)` | inside the form |
| `--ack-border-width` | `1px` | the form's own border |
| `--ack-shadow` | `none` | the form's own shadow |

A colour may be one value or `light-dark(a, b)`. The palette follows the page's `color-scheme`;
`theme="light" | "dark" | "system"` on a form, or `data-ack-theme` on an ancestor, names one.

```css
.brand-auth { --ack-color-primary: #63e0bf; --ack-radius: 0; --ack-font-family: 'IBM Plex Mono', monospace; }
```

## 2. A class per part

Every part has a stable class (`ack-title`, `ack-input`, …) and takes one of yours:

```tsx
<SignInForm classNames={{ button: 'pill' }} />
```

Slots: `root`, `header`, `title`, `description`, `alert`, `field`, `label`, `input`, `toggle`,
`hint`, `error`, `rules`, `rule`, `button`, `secondaryButton`, `provider`, `footer`. The provider
buttons (`ack-provider`, `data-provider="google"`) keep Google's own colours, as its branding
guidelines ask; any other provider takes the secondary look. State is on attributes,
so a theme never needs the kit's internals: `data-ack-state` (`idle`, `submitting`, `success`,
`error`) and `aria-busy` on the form, `aria-invalid` on a field, `data-invalid` on its wrapper,
`aria-disabled` on a busy button, `data-met` on a password rule, `data-kind` on an alert.

Every rule of the kit weighs one class, or one class and a state. So one class of yours wins
when your stylesheet comes after the kit's, and a state needs the same state on your selector
(`.pill:hover`). To stop depending on order, import the kit into a layer, which any unlayered
rule beats:

```css
@import 'aws-cognito-kit/styles.css' layer(auth-kit);
```

## 3. Your own markup

When the structure itself must differ, do not fight the forms: build on the hooks. Each returns
`{ submit, status, isSubmitting, error, data, reset }`, and `submit` never rejects.

```tsx
const signIn = useSignIn();
<YourForm onFinish={async (v) => { const out = await signIn.submit(v); if (out.ok) go(); }} loading={signIn.isSubmitting} />
```

`checkPassword(password, client.passwordPolicy)` gives the pool's rules to any UI.

Also per form: `labels` replaces any sentence (`DEFAULT_LABELS` lists them, for translation),
`errorMessages` the sentence for a Cognito error code, `headingLevel` the heading's level, and
`footer` takes your own links, which keep your own link styles.

## What the stylesheet promises

- It styles nothing outside a kit form: every selector starts with `.ack-`, there is no element,
  `:root` or `*` rule, and every custom property and keyframe is prefixed.
- A page that styles bare elements (`input`, `button`, `p`, `li`…) does not restyle the forms:
  each part resets its box, border, background, colour, font, spacing, decoration and list
  marker before saying what it is. A rule stronger than one class still wins, on purpose.
- No `!important`, no id, no web font, no reset of your page, no CSS framework, no runtime.
- Keyboard focus is always visible; the default palettes pass WCAG AA contrast in both schemes;
  fields are 16px or more so iOS does not zoom; nothing scrolls sideways at 320px.

`packages/web/tests/styles.test.ts` and `examples/web/tests/forms.spec.ts` hold each of these.

## Why this shape

| Alternative | Why not |
|---|---|
| CSS-in-JS (styled-components, Emotion) | A runtime and a peer dependency in every consumer, for five forms. |
| Tailwind or another utility framework | Forces the consumer's build to know the kit's classes. |
| CSS Modules | Hashed class names are exactly what a consumer cannot target. |
| Shadow DOM | Real isolation, but password managers and form autofill work poorly across it, and theming still needs variables. |
| `:where()` everywhere (zero specificity) | Trivial to override, but any bare-element rule of the page would restyle the forms. |
| Replaceable sub-components (`components={{ Button }}`) | A second API to keep stable; the hooks already serve anyone who needs other markup. |
| A full design system | Out of proportion: this is five forms. |

Plain CSS with two layers of custom properties (public `--ack-*`, read once each into a private
`--ack-_*`) is what lets a variable be set on any ancestor while every default stays in one
place.
