# Byte-Wise Secret Redactor

A Node program that masks API keys, email addresses and card numbers
in a log stream without ever decoding it.

Entry for the make.fun bounty: https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/sore-gustian/makefun-log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/sore-gustian/makefun-log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Run `node main.ts`; it reads the one file in `/input` and writes the
sanitized text to the matching `.out` file in `/output`, applying the
key, email and card replacements in that exact order and leaving every
other byte untouched.

The trick is refusing to decode. Every character the three patterns
can match is plain ASCII, and every byte of a multi-byte UTF-8
character sits above 0x7f, so a byte scanner sees the same matches a
regex would while accented letters and emoji pass through as inert
non-word bytes. Keys are hunted by their `k_` needle with a native
search, emails by their `@`, and cards by a four-byte stride that
skips most of the log in one check. Replacements shrink the buffer in
place, so the common case allocates nothing after the initial read.
