"""
Flag pattern helpers shared by the admin UI, the CSV/Excel importer and the
model validation.

Patterns look like ``CTF{prefix_<ran_16>_suffix}``; ``<ran_N>`` is replaced by
N random characters. Anything without ``<ran_N>`` is a static flag.
"""
import re

RANDOM_TOKEN_RE = re.compile(r'<ran_(\d+)>')

#: Smallest random part we are willing to generate.
MIN_RANDOM_LENGTH = 8
#: Largest random part we accept from a pattern (keeps flags copyable).
MAX_RANDOM_LENGTH = 128
#: Stored prefix/suffix. The old VARCHAR(50) truncated real flags.
FLAG_TEXT_MAX = 512


def parse_flag_pattern(pattern: str) -> dict:
    """
    Parse an admin supplied flag pattern.

    Returns a dict with ``flag_mode``, ``flag_prefix``, ``flag_suffix`` and
    ``random_flag_length``.

    Raises:
        ValueError: when the pattern contains more than one ``<ran_N>`` token.
            Only the first used to be substituted, so the rest was left in the
            flag as literal text.
    """
    pattern = pattern if pattern is not None else ''

    matches = list(RANDOM_TOKEN_RE.finditer(pattern))
    if len(matches) > 1:
        raise ValueError("A flag pattern can contain only one <ran_N> token")

    if not matches:
        return {
            'flag_mode': 'static',
            'flag_prefix': pattern[:FLAG_TEXT_MAX],
            'flag_suffix': '',
            'random_flag_length': 0,
        }

    match = matches[0]
    prefix, _, suffix = pattern.partition(match.group(0))
    try:
        length = int(match.group(1))
    except (TypeError, ValueError):
        length = MIN_RANDOM_LENGTH

    length = max(MIN_RANDOM_LENGTH, min(MAX_RANDOM_LENGTH, length))
    return {
        'flag_mode': 'random',
        'flag_prefix': prefix[:FLAG_TEXT_MAX],
        'flag_suffix': suffix[:FLAG_TEXT_MAX],
        'random_flag_length': length,
    }


def overlay_flag_pattern(data: dict) -> dict:
    """
    Make ``flag_pattern`` the source of truth when the form sent one.

    Hidden ``flag_prefix`` / ``flag_suffix`` fields are overwritten, including
    with an empty string. An empty suffix must stick: skipping it on update
    left the column default ``}`` in place and the next flag was rendered as
    ``CTF{flag}}``.
    """
    if not isinstance(data, dict):
        return data
    if 'flag_pattern' in data and data.get('flag_pattern') is not None:
        data.update(parse_flag_pattern(data.get('flag_pattern')))
    for key in ('flag_prefix', 'flag_suffix'):
        if key in data:
            value = data.get(key)
            data[key] = '' if value is None else str(value)[:FLAG_TEXT_MAX]
    return data


def build_flag_pattern(mode, prefix, suffix, length) -> str:
    """Rebuild the editable pattern string for the update form."""
    prefix = prefix or ''
    suffix = suffix or ''
    if mode == 'random' and length:
        return f"{prefix}<ran_{int(length)}>{suffix}"
    return f"{prefix}{suffix}"
