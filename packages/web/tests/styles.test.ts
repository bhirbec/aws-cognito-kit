// @vitest-environment node
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

/* The stylesheet's promises, checked on its text: it touches nothing outside the kit's forms, and
   anything in it can be overridden by one class. How it looks is checked in a browser. */

const css = readFileSync(fileURLToPath(new URL('../styles.css', import.meta.url)), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');

/** Every selector of every style rule, with at-rule wrappers looked through. */
const selectors = (): string[] => {
  const found: string[] = [];
  const walk = (block: string): void => {
    let depth = 0;
    let start = 0;
    let prelude = '';
    for (let i = 0; i < block.length; i++) {
      const char = block[i];
      if (char === '{') {
        if (depth === 0) prelude = block.slice(start, i).trim();
        depth++;
      } else if (char === '}') {
        depth--;
        if (depth === 0) {
          const body = block.slice(block.indexOf('{', start) + 1, i);
          if (prelude.startsWith('@media') || prelude.startsWith('@supports')) walk(body);
          else if (!prelude.startsWith('@')) found.push(...prelude.split(',').map((s) => s.trim()));
          start = i + 1;
        }
      }
    }
  };
  walk(css);
  return found;
};

/** (ids, classes/attributes/pseudo-classes, elements), with :where() counting for nothing. */
const specificity = (selector: string): [number, number, number] => {
  const bare = selector.replace(/:where\([^)]*\)/g, '');
  const pseudoElements = (bare.match(/::[\w-]+/g) ?? []).length;
  const plain = bare.replace(/::[\w-]+/g, '');
  const ids = (plain.match(/#[\w-]+/g) ?? []).length;
  const classes = (plain.match(/\.[\w-]+|\[[^\]]+\]|:[\w-]+/g) ?? []).length;
  const elements = (plain.replace(/\[[^\]]*\]/g, '').match(/(^|[\s>+~])[a-z][\w-]*/g) ?? []).length;
  return [ids, classes, elements + pseudoElements];
};

describe('styles.css', () => {
  const all = selectors();

  it('has rules to check', () => {
    expect(all.length).toBeGreaterThan(40);
    expect(all).toContain('.ack-root');
  });

  it('every selector is scoped to the kit: nothing outside a kit form can match', () => {
    const stray = all.filter((s) => !/^(\.ack-|\[data-ack-theme='(light|dark|system)'\] \.ack-root$|:where\(\.ack-[^)]*\)$)/.test(s));
    expect(stray).toEqual([]);
  });

  it('never styles a bare element, the root or the page', () => {
    expect(all.filter((s) => /(^|[\s>+~,])(html|body|\*|:root)\b/.test(s))).toEqual([]);
    // The one element named anywhere is the links the app puts in the footer, inside a :where().
    const naming = all.filter((s) => /(^|[\s>+~(])[a-z][\w-]*($|[\s>+~.:\[)])/.test(s.replace(/\[[^\]]*\]/g, '').replace(/::?[\w-]+(\([^)]*\))?/g, (m) => (m.startsWith(':where') ? m : ''))));
    expect(naming).toEqual([':where(.ack-footer a)']);
    expect(specificity(':where(.ack-footer a)')).toEqual([0, 0, 0]);
  });

  it('stays at one class, or one class plus a state: no id, no deep chain to out-specify', () => {
    for (const selector of all) {
      const [ids, classes] = specificity(selector);
      expect(ids, selector).toBe(0);
      expect(classes, selector).toBeLessThanOrEqual(2);
    }
  });

  it('uses no !important, no @import and no @font-face', () => {
    expect(css).not.toMatch(/!important/);
    expect(css).not.toMatch(/@import|@font-face/);
  });

  it('names every custom property and keyframe with the kit prefix', () => {
    const declared = [...css.matchAll(/(--[\w-]+)\s*:/g)].map((m) => m[1]!);
    expect(declared.length).toBeGreaterThan(10);
    expect(declared.filter((name) => !name.startsWith('--ack-_'))).toEqual([]);
    expect([...css.matchAll(/@keyframes\s+([\w-]+)/g)].map((m) => m[1])).toEqual(['ack-spin']);
  });

  it('reads each public variable in exactly one place, with a default', () => {
    const reads = [...css.matchAll(/var\((--ack-(?!_)[\w-]+)\s*,/g)].map((m) => m[1]!);
    expect(new Set(reads).size).toBe(reads.length);
    // The documented theming surface. Adding one here means documenting it in docs/styling.md.
    expect(reads.sort()).toEqual([
      '--ack-border-width',
      '--ack-color-bg',
      '--ack-color-border',
      '--ack-color-danger',
      '--ack-color-focus',
      '--ack-color-input-bg',
      '--ack-color-muted',
      '--ack-color-on-primary',
      '--ack-color-primary',
      '--ack-color-success',
      '--ack-color-text',
      '--ack-control-height',
      '--ack-font-family',
      '--ack-font-size',
      '--ack-max-width',
      '--ack-padding',
      '--ack-radius',
      '--ack-shadow',
      '--ack-space',
    ]);
    // No public variable is ever read without a default, which would break an unthemed form.
    expect(css).not.toMatch(/var\(--ack-(?!_)[\w-]+\)/);
  });

  it('gives every interactive part a visible keyboard focus style', () => {
    for (const part of ['.ack-input', '.ack-button', '.ack-secondary-button', '.ack-provider', '.ack-toggle']) {
      expect(all, part).toContain(`${part}:focus-visible`);
    }
    expect(css).not.toMatch(/outline:\s*(none|0)\b/);
  });
});
