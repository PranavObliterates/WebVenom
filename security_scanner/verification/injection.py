"""Offline injection contracts for local test observations."""

import re
from collections import Counter
from html import escape, unescape
from urllib.parse import quote

from .spec import Check, distinct_ids


# A05. Explicit output contracts for a single component, never whole documents.
def html_text(original: str, rendered: str):
    if not any(c in original for c in "<>&"):
        raise ValueError
    return rendered in (
        escape(original, quote=False),
        escape(original),
        _markup(original),
    )


def _markup(original):
    return escape(original).replace("&quot;", "&#34;").replace("&#x27;", "&#39;")


def html_attribute(original: str, rendered: str):
    if not any(c in original for c in "\"'"):
        raise ValueError
    return rendered in (escape(original), _markup(original))


def query_component(original: str, rendered: str):
    encoded = quote(original, safe="")
    if encoded == original:
        raise ValueError
    return rendered == encoded


def index_range(index: int, length: int, accepted: bool):
    if length < 0:
        raise ValueError
    return accepted == (0 <= index < length)


def number_range(value: int, minimum: int, maximum: int, accepted: bool):
    if minimum > maximum:
        raise ValueError
    return accepted == (minimum <= value <= maximum)


def argument_vector(expected: list[str], observed: list[str]):
    if not expected:
        raise ValueError
    return observed == expected


def bound_query(
    template: str, statement: str, expected_args: list[str], bound_args: list[str]
):
    # Compare only plain, single-statement DB-API qmark templates. Quoting,
    # comments, named/numbered parameters and dialect operators require
    # driver-specific evidence. Never try to parse or execute SQL here.
    if (
        not expected_args
        or template.count("?") != len(expected_args)
        or not re.fullmatch(r"[a-zA-Z0-9_.,() <>!=?*+\t\r\n-]+", template)
        or "--" in template
        or re.search(r"[a-zA-Z0-9_?]\?|\?[a-zA-Z0-9_?]", template)
    ):
        raise ValueError
    return statement == template and bound_args == expected_args


def header_value(value: str, accepted: bool):
    return accepted == ("\r" not in value and "\n" not in value)


# Optional metadata from a companion service. Never load code into the library.
def php_includes(approved_files: list[str], included_files: list[str]):
    if not approved_files or not included_files:
        raise ValueError
    return set(included_files) <= set(approved_files)


def java_critical_field(public: bool, static: bool, final: bool):
    # The caller identifies a critical public instance field.
    if not public or static:
        raise ValueError
    return final


def java_shared_field(public: bool, static: bool, final: bool):
    if not public or not static:
        raise ValueError
    return final


def downstream_record(delimiter: str, original: str, decoded_fields: list[str]):
    if len(delimiter) != 1 or delimiter not in original:
        raise ValueError
    return decoded_fields == [original]


def equivalent_inputs(
    representations: list[str],
    canonical: str,
    decoded: list[str],
    accepted: list[int],
    expected: bool,
):
    if (
        len(set(representations)) < 2
        or len(representations) != len(set(representations))
        or len(decoded) != len(representations)
        or len(accepted) != len(decoded)
        or not set(accepted) <= {0, 1}
    ):
        raise ValueError
    return all(v == canonical for v in decoded) and all(
        v == int(expected) for v in accepted
    )


def fixed_command(approved_executable: str, observed_executable: str, shell: bool):
    return not shell and observed_executable == approved_executable


def plain_fragment(original: str, fragment: str):
    if "<" not in original:
        raise ValueError
    return "<" not in fragment and unescape(fragment) == original


def element_identifier(identifier: str):
    return re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", identifier) is not None


def ldap_filter_value(original: str, encoded: str):
    special = {"*", "(", ")", "\\", "\x00"}
    if not original.isascii() or special.isdisjoint(original):
        raise ValueError
    expected = "".join(f"\\{ord(c):02x}" if c in special else c for c in original)
    return (
        re.sub(r"\\[0-9A-Fa-f]{2}", lambda match: match[0].lower(), encoded) == expected
    )


def xml_leaf(original: str, parsed_text: str, child_count: int, attribute_count: int):
    if min(child_count, attribute_count) < 0 or not any(c in original for c in "<&"):
        raise ValueError
    return parsed_text == original and child_count == attribute_count == 0


def one_line_record(original: str, record: str):
    if not any(c in original for c in "\r\n"):
        raise ValueError
    return not any(c in record for c in "\r\n")


def runtime_sources(approved_ids: list[str], loaded_ids: list[str]):
    distinct_ids(approved_ids, loaded_ids)
    if not loaded_ids or not approved_ids:
        raise ValueError
    return set(loaded_ids) <= set(approved_ids)


def expression_inputs(external_fields: list[str], instruction_fields: list[str]):
    distinct_ids(external_fields, instruction_fields)
    if not external_fields:
        raise ValueError
    return set(external_fields).isdisjoint(instruction_fields)


def generated_directives(approved: list[str], emitted: list[str]):
    return emitted == approved


def include_processing(submitted_roots: list[str], include_enabled_roots: list[str]):
    distinct_ids(submitted_roots, include_enabled_roots)
    if not submitted_roots:
        raise ValueError
    return set(submitted_roots).isdisjoint(include_enabled_roots)


def resource_key(
    keys: list[str], resource_ids: list[str], requested: str, resolved: list[str]
):
    if not keys or len(set(keys)) != len(keys) or len(keys) != len(resource_ids):
        raise ValueError
    return resolved == (
        [resource_ids[keys.index(requested)]] if requested in keys else []
    )


def xml_required_fields(required: list[str], observed: list[str], admitted: bool):
    if not required or len(set(required)) != len(required):
        raise ValueError
    counts = Counter(observed)
    return not admitted or all(counts[k] == 1 for k in required)


def process_search(approved_dirs: list[str], effective_dirs: list[str]):
    if not approved_dirs:
        raise ValueError
    return approved_dirs == effective_dirs


def parser_agreement(producer: list[str], consumer: list[str]):
    if not producer:
        raise ValueError
    return producer == consumer


def reserved_separator(reserved: str, identifier: str, admitted: bool):
    if len(reserved) != 1 or reserved not in identifier:
        raise ValueError
    return not admitted


def class_dispatch(approved_classes: list[str], selected_class: str):
    if not approved_classes:
        raise ValueError
    return selected_class in approved_classes


def resource_origin(approved_origins: list[str], observed_chain: list[str]):
    if not approved_origins or not observed_chain:
        raise ValueError
    return set(observed_chain) <= set(approved_origins)


def xpath_binding(
    template: str, expression: str, variable: str, expected: str, bound: str
):
    # Single-variable subset. A marker inside a literal is not a binding.
    if (
        any(c in template for c in ["'", '"'])
        or template.count("$") != 1
        or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", variable)
        or not re.search(r"\$" + variable + r"(?![\w.:-])", template)
    ):
        raise ValueError
    return expression == template and bound == expected


def response_type(approved_media_type: str, content_type: str):
    if not re.fullmatch(r"[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+", approved_media_type):
        raise ValueError
    return content_type.lower() == approved_media_type.lower()


def expression_template(template: str, inputs: list[str], expressions: list[str]):
    if (
        len(inputs) < 2
        or len(set(inputs)) != len(inputs)
        or len(expressions) != len(inputs)
    ):
        raise ValueError
    return all(v == template for v in expressions)


CHECKS = (
    Check(
        79,
        "1.2.1",
        "Apply HTML text encoding to the individual text component.",
        html_text,
    ),
    Check(
        83,
        "1.2.1",
        "Encode both quotes and markup in quoted ordinary HTML attributes.",
        html_attribute,
    ),
    Check(
        116,
        "1.2.2",
        "Percent-encode one query component using UTF-8 and no extra safe characters.",
        query_component,
    ),
    Check(
        129,
        "2.2.1",
        "Enforce zero-based indexing within the actual collection length.",
        index_range,
    ),
    Check(
        20, "2.2.1", "Enforce the declared inclusive numeric interval.", number_range
    ),
    Check(
        88,
        "1.2.5",
        "Keep the documented argument order and boundaries.",
        argument_vector,
    ),
    Check(
        89,
        "1.2.4",
        "Keep the qmark statement fixed and pass the expected arguments separately.",
        bound_query,
    ),
    Check(
        113, "1.3.3", "Reject line breaks in a single HTTP header value.", header_value
    ),
    Check(
        98,
        "5.3.2",
        "Restrict the PHP include list to approved canonical file identities.",
        php_includes,
    ),
    Check(
        493,
        None,
        "Declare the designated public instance field final or reduce its visibility.",
        java_critical_field,
    ),
    Check(
        500,
        None,
        "Declare the public static field final or reduce its visibility.",
        java_shared_field,
    ),
    Check(
        74,
        "1.1.2",
        "Ensure a delimiter-bearing field reaches the consumer as a single unchanged field.",
        downstream_record,
    ),
    Check(
        76,
        "1.1.1",
        "Compare two distinct representations of the same policy input after decoding.",
        equivalent_inputs,
    ),
    Check(
        77,
        "1.2.5",
        "Use the approved executable without shell interpretation.",
        fixed_command,
    ),
    Check(
        80,
        "1.2.1",
        "Preserve inert text in a single HTML text fragment without extra markup.",
        plain_fragment,
    ),
    Check(
        86,
        "1.2.1",
        "Apply the documented ASCII letter, digit, dash and underscore identifier profile.",
        element_identifier,
    ),
    Check(
        90,
        "1.2.6",
        "Escape the five reserved characters in a single ASCII LDAP filter assertion value.",
        ldap_filter_value,
    ),
    Check(
        91,
        "1.2.1",
        "Preserve one XML text node without changing the element structure.",
        xml_leaf,
    ),
    Check(
        93,
        "1.3.3",
        "Keep a multiline fixture value on one physical output line before the record terminator.",
        one_line_record,
    ),
    Check(
        94,
        "1.3.2",
        "Allow only reviewed sources of dynamically loaded instructions.",
        runtime_sources,
    ),
    Check(
        95,
        "1.3.2",
        "Keep untrusted field origins out of the evaluated instruction stream.",
        expression_inputs,
    ),
    Check(
        96,
        "1.3.3",
        "Compare ordered directives in a generated file against a fixed build manifest.",
        generated_directives,
    ),
    Check(
        97,
        None,
        "Disable server-side include processing for directories containing submitted pages.",
        include_processing,
    ),
    Check(
        99,
        "2.2.1",
        "Resolve only approved logical resource keys to the expected internal identities.",
        resource_key,
    ),
    Check(
        112,
        "2.2.1",
        "Require every mandatory XML field exactly once in an admitted flat record.",
        xml_required_fields,
    ),
    Check(
        114,
        "1.2.5",
        "Use only approved executable search directories in their intended order.",
        process_search,
    ),
    Check(
        115,
        "1.5.3",
        "Reconcile ordered field tokens including duplicates across producer and consumer.",
        parser_agreement,
    ),
    Check(
        159,
        "2.2.1",
        "Reject reserved delimiters in identifiers with a no-delimiter contract.",
        reserved_separator,
    ),
    Check(
        470,
        "1.5.2",
        "Constrain selected class identities to the approved dispatch table.",
        class_dispatch,
    ),
    Check(
        610,
        "1.3.6",
        "Restrict all recorded resource origins including final destinations to approved canonical origins.",
        resource_origin,
    ),
    Check(
        643,
        "1.2.7",
        "Keep the fixed XPath template and bind the designated variable separately.",
        xpath_binding,
    ),
    Check(
        644,
        "4.1.1",
        "Keep a response media type fixed to its approved value for inert content.",
        response_type,
    ),
    Check(
        917,
        "1.3.7",
        "Keep expression source fixed across two distinct bound inputs.",
        expression_template,
    ),
)
