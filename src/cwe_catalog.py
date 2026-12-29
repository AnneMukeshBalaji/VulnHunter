"""Canonical CWE vocabulary, severity mapping, and defensive remediation notes."""
from __future__ import annotations

from typing import Any

CWE_CLASSES: tuple[str, ...] = (
    "CWE-119", "CWE-20", "CWE-399", "CWE-125", "CWE-264", "CWE-200",
    "CWE-189", "CWE-416", "CWE-190", "CWE-362", "CWE-476", "CWE-787",
    "CWE-284", "CWE-254", "CWE-310", "Other",
)

SEVERITY_CLASSES: tuple[str, ...] = ("Low", "Medium", "High", "Critical")
SEVERITY_TO_ID: dict[str, int] = {name.upper(): idx for idx, name in enumerate(SEVERITY_CLASSES)}
ID_TO_SEVERITY: dict[int, str] = {idx: name for idx, name in enumerate(SEVERITY_CLASSES)}

CWE_INFO: dict[str, dict[str, str]] = {
    "CWE-119": {
        "name": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        "summary": "Reads or writes may cross the intended start or end of a memory buffer.",
        "fix_direction": "Validate buffer lengths before copy/index operations, prefer bounds-checked APIs, and check allocation sizes.",
    },
    "CWE-20": {
        "name": "Improper Input Validation",
        "summary": "Input values may not be strictly validated for type, range, format, or length before use.",
        "fix_direction": "Apply allow-list validation on untrusted inputs and reject unexpected lengths, signs, or encodings early.",
    },
    "CWE-399": {
        "name": "Resource Management Errors",
        "summary": "Memory, file descriptors, locks, or other finite resources may be improperly managed or exhausted.",
        "fix_direction": "Enforce resource limits and release allocated handles on every normal and error-handling path.",
    },
    "CWE-125": {
        "name": "Out-of-bounds Read",
        "summary": "Code may read past the end or before the beginning of an allocated buffer.",
        "fix_direction": "Check index and length bounds against the actual buffer capacity prior to dereferencing or copying.",
    },
    "CWE-264": {
        "name": "Permissions, Privileges, and Access Controls",
        "summary": "Privilege checks or permission boundaries may be missing, incomplete, or bypassable.",
        "fix_direction": "Verify caller privileges on the authoritative path and enforce least privilege by default.",
    },
    "CWE-200": {
        "name": "Exposure of Sensitive Information to an Unauthorized Actor",
        "summary": "Internal memory contents, credentials, or diagnostic details may leak across a trust boundary.",
        "fix_direction": "Zero-initialize buffers before export, scrub sensitive fields from logs/errors, and enforce access checks.",
    },
    "CWE-189": {
        "name": "Numeric Errors",
        "summary": "Arithmetic, signedness, or integer conversion errors may distort sizes, offsets, or checks.",
        "fix_direction": "Use explicit fixed-width unsigned types for sizes, check conversions for truncation/sign changes, and guard arithmetic.",
    },
    "CWE-416": {
        "name": "Use After Free",
        "summary": "A pointer may be dereferenced after the underlying memory allocation has already been freed.",
        "fix_direction": "Clarify ownership, null pointers after freeing, and ensure all references terminate before deallocation.",
    },
    "CWE-190": {
        "name": "Integer Overflow or Wraparound",
        "summary": "Integer arithmetic may exceed the type range and wrap, producing smaller-than-expected sizes or indices.",
        "fix_direction": "Use checked arithmetic or overflow guards before computing allocation sizes, loop bounds, or offsets.",
    },
    "CWE-362": {
        "name": "Concurrent Execution using Shared Resource with Improper Synchronization",
        "summary": "Shared state may be accessed concurrently without consistent locking or atomic operations.",
        "fix_direction": "Protect shared state with consistent locks or atomics and eliminate time-of-check to time-of-use gaps.",
    },
    "CWE-476": {
        "name": "NULL Pointer Dereference",
        "summary": "A pointer that can be NULL may be dereferenced without checking first.",
        "fix_direction": "Check pointers returned by allocations or lookups for NULL before dereference and handle errors cleanly.",
    },
    "CWE-787": {
        "name": "Out-of-bounds Write",
        "summary": "Code may write past the bounds of an allocated buffer, risking memory corruption.",
        "fix_direction": "Verify destination capacity including null terminators and replace unbounded writes with length-bounded equivalents.",
    },
    "CWE-284": {
        "name": "Improper Access Control",
        "summary": "Access restrictions to a resource or operation may not be consistently enforced.",
        "fix_direction": "Centralize authorization checks before sensitive actions and fail closed when checks cannot be verified.",
    },
    "CWE-254": {
        "name": "Security Features (CWE Category)",
        "summary": "A security mechanism (authentication, validation, or isolation) may be weakened or misapplied.",
        "fix_direction": "Review the security control assumptions against threat boundaries and fail safely on error conditions.",
    },
    "CWE-310": {
        "name": "Cryptographic Issues (CWE Category)",
        "summary": "Cryptographic primitives, randomness, verification, or key handling may be incorrectly used.",
        "fix_direction": "Use maintained standard cryptographic libraries, verify signatures/tags strictly, and avoid custom algorithms.",
    },
    "Other": {
        "name": "Other / Less-Frequent CWE Category",
        "summary": "The predicted weakness falls outside the top 15 CWE classes in the BigVul training vocabulary.",
        "fix_direction": "Manually inspect the flagged line and surrounding data flow to identify the specific weakness class.",
    },
}


def describe_cwe(cwe_id: str) -> dict[str, Any]:
    """Return human-readable name, plain-language summary, and defensive fix direction."""
    key = cwe_id if cwe_id in CWE_INFO else "Other"
    info = CWE_INFO[key]
    return {
        "cwe_id": key,
        "cwe_name": info["name"],
        "summary": info["summary"],
        "fix_direction": info["fix_direction"],
    }
