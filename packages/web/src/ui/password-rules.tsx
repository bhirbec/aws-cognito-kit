import { checkPassword, type PasswordPolicy, type PasswordRule } from '../core/index.js';
import { fill, type Labels } from './labels.js';
import { cx, type ClassNames } from './parts.js';

const TEXT: Record<PasswordRule, keyof Labels> = {
  minLength: 'ruleMinLength',
  lowercase: 'ruleLowercase',
  uppercase: 'ruleUppercase',
  digit: 'ruleDigit',
  symbol: 'ruleSymbol',
};

/** The pool's password rules, each marked met or not as the user types. Read out with the field it describes. */
export function PasswordRules(props: { password: string; policy: PasswordPolicy; labels: Labels; classNames?: ClassNames }) {
  const { labels, policy, classNames = {} } = props;
  return (
    <ul className={cx('ack-rules', classNames.rules)}>
      {checkPassword(props.password, policy).map(({ rule, ok }) => (
        <li key={rule} className={cx('ack-rule', classNames.rule)} data-met={ok}>
          <span className="ack-visually-hidden">{ok ? labels.ruleMet : labels.ruleUnmet} </span>
          {fill(labels[TEXT[rule]], { n: policy.minLength })}
        </li>
      ))}
    </ul>
  );
}
