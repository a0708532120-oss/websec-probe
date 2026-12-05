// Result levels shared by every check. A run exits with code 1 when at least one FAIL is reported.

export const PASS = 'PASS';
export const WARN = 'WARN';
export const FAIL = 'FAIL';
export const SKIP = 'SKIP';
export const LEVELS = [FAIL, WARN, PASS, SKIP];
