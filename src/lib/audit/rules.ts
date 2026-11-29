/**
 * Static security rules (SAST), grouped by language under ./rule-sets.
 *
 * To keep false positives down:
 *  - a match only counts when it starts in real code, not inside a comment or a string literal
 *    (the scanner checks the match offset against a masked copy of the file);
 *  - `requires` limits a rule to files that use the relevant API at all (e.g. `child_process`);
 *  - `refine` can drop or re-grade a match after looking at the line around it.
 */
import { BACKEND_RULES } from './rule-sets/backend'
import { JS_RULES } from './rule-sets/javascript'
import { NATIVE_RULES } from './rule-sets/native'
import { PYTHON_RULES } from './rule-sets/python'
import type { CodeRule } from './rule-sets/shared'

export { JS, type CodeRule, type RuleContext } from './rule-sets/shared'

export const CODE_RULES: CodeRule[] = [...JS_RULES, ...PYTHON_RULES, ...BACKEND_RULES, ...NATIVE_RULES]
