// How text that comes from the project (file, folder, table and policy names, assistant notes) is written into the brief and the
// report. A name must never be able to close a code span, start a heading or a list, or add a line, so backticks and every control
// or line-breaking character are written as \uXXXX. The same code means the same character in JSON, so nothing is lost.
const UNSAFE = /[`\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;

export const prose = (value) => String(value ?? '').replace(UNSAFE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
export const codeSpan = (value) => `\`${prose(value)}\``;
