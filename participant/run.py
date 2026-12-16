"""Qualify the local participant clients on synthetic isolated loopback only."""
import io
import re
from pathlib import Path
import subprocess as sp
import sys
import tarfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "ci"), str(HERE.parent)]
import delivery
from frappe_qualification.run import HUB, removed

SOURCES = {"client.py", "session.py", "transport.py", "test_participant.py"}
CASES = {
    "test_reject_invalid_channel_header",
    "test_refuse_command_line_channel",
    "test_private_channels_outside_command_line",
    "test_lost_reply_with_diagnostic",
    "test_diagnostic_output_is_rejected",
    "test_superseded_observations",
    "test_quit_with_pending_selection",
    "test_failed_start_closes_channels",
    "test_release_closed_handle",
    "test_late_complete_response",
    "test_terminal_journal_refusal",
    "test_kernel_denies_side_channels",
    "test_transport_diagnostic_is_fatal",
    "test_bootstrap_assignment",
    "test_both_long_aliases",
    "test_local_reply_loss",
    "test_idle_expiry",
    "test_bad_encoding_cancels",
    "test_close_during_launch",
    "test_two_tenant_effects",
    "test_assignment_cannot_be_replaced",
    "test_bad_or_swapped_binding",
    "test_cancel_and_replacement",
    "test_concurrent_grants",
    "test_deadline_includes_every_transport_step",
    "test_early_exit_and_wrong_confirmation",
    "test_expiry_and_recording_capacity",
    "test_explicit_denial_and_urgent_pause",
    "test_four_assignments",
    "test_framing_and_no_redirect",
    "test_identical_double_submit",
    "test_independent_grants_and_publication",
    "test_lost_reply_after_commit",
    "test_mismatched_transition",
    "test_no_queued_effect",
    "test_post_send_reply_shape_and_timeout",
    "test_prior_prompt_and_foreign_input",
    "test_process_boundaries",
    "test_replacement_and_old_prompt",
    "test_restricted_input",
    "test_revoke_races_resume",
    "test_unsafe_policy",
    "test_withdraw_active_and_regrant",
    "test_withdraw_in_flight",
    "test_withdraw_on_draft_and_race_approval",
}
SCRIPT = """
set -eu
umask 077
python3 -IB /retention.py >&2
mkdir /tmp/subject /tmp/socket
tar xf - -C /tmp/subject --no-same-owner
initdb -D /tmp/data --auth-local=peer --auth-host=reject --no-locale -E UTF8 >/dev/null
pg_ctl -D /tmp/data -o "-k /tmp/socket -h '' -c log_min_messages=fatal -c log_min_error_statement=panic -c shared_buffers=16MB" -w start >/dev/null
trap 'pg_ctl -D /tmp/data -m immediate -w stop >/dev/null' EXIT
python3 -IB /tmp/subject/test_participant.py
"""


def read(path):
    if path.parent != HERE or path.resolve() != path or path.name not in SOURCES:
        raise ValueError("unexpected source")
    if not path.is_file() or path.stat().st_size > 131072:
        raise ValueError("source bounds")
    return path.read_bytes()


def sources():
    bundle = io.BytesIO()
    with tarfile.open(fileobj=bundle, mode="w") as archive:
        for filename in sorted(SOURCES):
            data = read(HERE / filename)
            item = tarfile.TarInfo(filename)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return bundle.getvalue()


def complete(output):
    return output == (" ".join(sorted(CASES)) + "\n").encode()


PROBES = (b"Loopback verified, no external routes, independent watchdog active.\n"
          b"Fresh trust rejects prior signature. Teardown, 24h and day-30 boundaries verified.\n")


def verify_removal(name, image):
    try:
        removed(name)
    except RuntimeError:
        # A disconnected Docker client can leave a Created container with no watchdog.
        listing = ["docker", "ps", "-aq", "--no-trunc", "--filter", "status=created",
                   "--filter", "name=^/"+name+"$", "--filter", "ancestor="+image,
                   "--filter", "label=ohh.009="+name]
        cid = sp.check_output(listing, timeout=20).decode().strip()
        if not re.fullmatch("[a-f0-9]{64}", cid):
            raise
        sp.check_output(["docker", "rm", cid], timeout=20)
        removed(name)


def execute(image, archive):
    name = "ohh-participant-" + uuid.uuid4().hex
    try:
        return sp.run([*HUB, "--name", name, "--label", "ohh.009="+name,
                       "-i", image, "timeout", "-s", "KILL",
                       "240", "sh", "-ec", SCRIPT], input=archive, capture_output=True, timeout=275)
    finally:
        verify_removal(name, image)


def main():
    if sys.argv[1:]:
        raise ValueError("no external inputs")
    archive = sources()
    image = delivery.build("exchange")
    delivery.preflight(image)
    result = execute(image, archive)
    if result.returncode or result.stderr != PROBES or not complete(result.stdout):
        for line in result.stdout.splitlines():
            if line.split() and line.split()[0] in {n.encode() for n in CASES}:
                print(line.split()[0].decode(), "unverified")
        raise RuntimeError("participant qualification failed")
    print("Verified", len(CASES), "participant cases and removal.")


if __name__ == "__main__":
    main()
