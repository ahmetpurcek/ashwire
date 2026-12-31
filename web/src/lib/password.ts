export const PASSWORD_HINT = 'At least 15 characters. A few words in a row work well.';

/** The rules of the engine (`web_auth.c`), so that a person sees them while typing. */
export function passwordRules(user: string, pw: string): Array<{ text: string; ok: boolean }> {
  const low = pw.toLowerCase(), name = user.trim().toLowerCase();
  return [
    { text: '15 characters or more', ok: pw.length >= 15 && pw.length <= 128 },
    { text: 'At least 6 different characters', ok: new Set(low).size >= 6 },
    { text: 'No user name, "ashwire" or well-known password in it', ok: pw.length > 0 && !(name && low.includes(name)) && !/ashwire|1234567|qwerty|password/.test(low) },
  ];
}

export const userNameOk = (name: string) => /^[a-zA-Z0-9_.-]{3,48}$/.test(name.trim());
