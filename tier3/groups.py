"""The groups of tier 3 (DM-73): each test in exactly one, each group a job.

Tier 3 runs as a matrix of ``tier3.yml``: one job per group, each on its own
clean runner with its own preparation of the box. A group that needs the
blank installed gets it from a fixture (``NEEDS_BOX``) -- except ``b`` and
``d``, whose first test is an install on a clean box itself (``FIRST``).
Inside a group the tests run in the order of their files.

``GROUPS`` is the one table: a test function of ``tier3/test_*.py`` and its
group. ``python tier3/groups.py`` checks, without running a test, that every
test function is in exactly one group, every row names a test that exists,
and the groups of the table are exactly the ``matrix.group`` of the job in
``tier3.yml``; ``--selftest`` plants each defect it must catch. A test without
a group is not skipped quietly: tier 3 refuses to collect it (``select``).

The groups are eight (DM-367, the owner's word of 22.12): each is a runner of
its own, and fewer runners meet less often one whose port 443 is taken. They
are cut by what a group costs (DM-208): the preparation of its job, the install
of its box and its tests -- the longest group up to 16 minutes. No check holds
that number: it is read from the run. What a cut must keep is
in three tables the same check reads (``stands``): ``FIRST`` and ``LAST`` --
the tests that open and close their group -- and ``CHAINS`` -- the tests that
stand on each other, together and one after another. A test moved to another
group, or a new one put between two of a chain, is refused here, in tier 1,
not found red on the stand.

    python tier3/groups.py
    python tier3/groups.py --selftest

The groups a push runs (DM-125): ``affected`` maps the files a push changed to
the groups that read them -- a file of tier 3 to the groups of its tests, the
machine, the box's preparation and any path the map does not know to every
group, tier 1, the documents and the contract's schemas to none. A pull
request and a run by hand run every group. ``full_run`` is the gate of a
release: a run of tier 3 on the commit where every group ran green -- a run of
some groups is never a release's.

    python tier3/groups.py --affected PATHS_FILE   (no file: every group)
    python tier3/groups.py --full-run RUNS_JSON JOBS_DIR

Only the standard library at the top: the job that plans the groups and the
gate of a release run it with the runner's own Python.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

HERE = Path(__file__).resolve().parent
WORKFLOW = HERE.parent / ".github" / "workflows" / "tier3.yml"

GROUPS: tuple[tuple[str, str], ...] = (
    # a -- no install: the box, the host, the passport, the sources, checks
    ("test_probe_DM_16_status_on_a_fresh_box_is_green", "a"),
    ("test_probe_DM_16_box_files_are_private_on_the_runner", "a"),
    ("test_tier3_install_sh_shows_its_own_lines_alone", "a"),
    ("test_tier3_install_sh_refused_shows_why_the_tail_and_the_log", "a"),
    # the box with no /opt/pridem, given back after: the first install and a
    # self-update out of the machine's closed repository (DM-420)
    ("test_probe_DM_420_a_clean_box_gets_a_closed_machine", "a"),
    # a measure before the host's probes: docker-ce and provision_host (DM-190)
    ("test_tier3_provision_host_on_a_host_with_docker_ce", "a"),
    ("test_probe_DM_12_host_steps_on_a_clean_runner", "a"),
    ("test_probe_DM_12_planted_dpkg_lock_waits_then_passes", "a"),
    ("test_probe_DM_12_planted_dpkg_lock_over_timeout_is_red_without_checkmark", "a"),
    ("test_probe_DM_132_swap_on_the_box_and_memory_refused", "a"),  # DM-132
    ("test_tier3_box_decrypts_its_passport_from_the_panel", "a"),
    ("test_tier3_passport_not_for_this_box_is_red_with_its_key", "a"),
    ("test_probe_DM_10_blank_is_fetched_by_ref_over_ssh", "a"),
    ("test_tier3_ssh_github_on_443_serves_the_pinned_keys", "a"),  # DM-188
    ("test_tier3_check_of_the_blank_and_of_a_planted_copy", "a"),
    # test.services against the compose of its stack (DM-209)
    ("test_tier3_check_refuses_a_test_service_its_compose_has_not", "a"),
    ("test_tier3_compose_takes_a_single_quoted_value_as_it_is", "a"),
    ("test_tier3_certbot_tag_has_the_pinned_digest", "a"),
    ("test_tier3_the_panel_s_host_through_the_machine_s_proxy", "a"),  # DM-146
    # the proxy refuses a name off its list before any lookup of it (DM-188)
    ("test_probe_DM_188_an_unlisted_name_is_never_resolved_by_the_proxy", "a"),
    # the last of a: SIGKILL with a process left holding the lock (DM-24);
    # it leaves the box half installed
    ("test_probe_DM_24_sigkill_leaves_the_lock_to_the_grandchild", "a"),
    # b -- the whole install and tests on the box it leaves: the proxy of DM-64,
    # the build mode of packages with the build mode of the blank, the brand by a
    # branch (DM-237), both slots from one package, reinstall, a budget of the
    # build cache the box is over (FIX DM-126); then the machine updates itself
    # from the Panel (DM-163) -- it registers the box, so not in one group with
    # c, j or the two of DM-144, and no test runs after it: the machine is
    # another version
    ("test_tier3_the_whole_install_of_the_blank", "b"),
    ("test_tier3_the_new_health_of_the_blank_and_its_service", "b"),
    ("test_probe_DM_64_product_reaches_only_its_egress_hosts", "b"),
    ("test_tier3_build_mode_of_the_blank", "b"),
    ("test_probe_DM_237_brand_by_branch_and_update_brand_alone", "b"),
    ("test_tier3_both_slots_from_one_brand_package_by_subpath", "b"),
    ("test_probe_DM_237_fix_one_brand_by_branch_on_two_slots_switches_once", "b"),
    # DM-354: the skin and the service on commits of the test server
    ("test_probe_DM_354_a_test_server_stands_its_parts_on_commits", "b"),
    ("test_tier3_reinstall_keeps_the_persistent_volume", "b"),
    ("test_tier3_gc_trims_the_build_cache_to_the_budget", "b"),
    ("test_probe_DM_163_self_update_from_the_panel", "b"),
    # DM-428: a command behind the self-update, run by the new machine
    ("test_probe_DM_428_a_command_behind_a_self_update_from_the_panel", "b"),
    # c, and every group after d -- an install of their own each, by a fixture
    # (NEEDS_BOX). c: runtime packages, a service of the edition, languages,
    # options, derive with no network, a point, the state of the box with its
    # lock held (DM-136); then a stop for migrate and what stands on the head it
    # leaves the database at -- a dump, its restore half-way, a reset -- then the
    # box registers in a Panel on the loopback, its agent, the Panel away and back
    # (DM-139, DM-141)
    ("test_probe_DM_58_skin_version_switch_needs_no_rebuild", "c"),
    ("test_tier3_a_service_of_the_edition_goes_up_before_the_product", "c"),
    ("test_tier3_two_instances_with_their_own_languages", "c"),
    ("test_tier3_an_option_off_is_the_literal_and_on_the_value", "c"),
    ("test_tier3_product_derive_reaches_nothing", "c"),
    ("test_tier3_only_the_declared_consumer_reaches_a_point", "c"),
    # a service with no route and the address of the dependency (DM-432)
    ("test_probe_DM_432_a_background_service_reaches_its_dependency", "c"),
    ("test_tier3_state_of_the_box_with_its_lock_held", "c"),
    # whose address the product gets behind Cloudflare and past it (DM-435)
    ("test_probe_DM_435_the_product_gets_the_person_s_address", "c"),
    ("test_tier3_services_stopped_for_migrate_come_back", "c"),
    ("test_tier3_a_dump_of_the_blank_restores_what_was_in_it", "c"),
    ("test_tier3_a_restore_that_fails_half_way_leaves_the_database_as_it_was", "c"),
    ("test_tier3_a_reset_of_the_blank_makes_its_database_new", "c"),
    # restore into a new database and the swap; reset by the code's head (DM-186)
    ("test_probe_DM_186_S9_an_older_dump_restores_the_database_it_was", "c"),
    ("test_probe_DM_186_B12_a_reset_is_green_ahead_of_and_behind_the_code", "c"),
    ("test_probe_DM_139_register_on_the_runner", "c"),
    ("test_probe_DM_141_agent_on_the_runner", "c"),
    ("test_probe_DM_141_no_verdict_lost_on_the_runner", "c"),
    # d -- a clean box: a first install stopped by stop-run (DM-309) and its
    # destroy (DM-126), the blank with its service (DM-59), every journal of the
    # group so far (DM-137), the apt timers on, stopped again by the test
    # (DM-105)
    ("test_tier3_a_run_stopped_by_stop_run_runs_its_finally", "d"),
    ("test_tier3_destroy_after_an_interrupted_install", "d"),
    ("test_probe_DM_59_product_gets_the_seams_of_its_service_after_health", "d"),
    ("test_tier3_every_journal_has_its_seq_and_its_end", "d"),
    ("test_tier3_doctor_is_empty_with_the_apt_timers_on", "d"),
    # d, on the box these leave: a skin in a frontend built from the root, the
    # agent's checks with their planted defects and the Panel away in the middle
    # of a run (DM-144; not in q: a backup q leaves waiting is given to their
    # Panel, which has no place for it), a package out of step (DM-291)
    ("test_tier3_a_skin_built_into_a_frontend_built_from_the_root", "d"),
    ("test_probe_DM_144_a_planted_defect_reddens_the_agent_s_checks", "d"),
    ("test_probe_DM_144_the_panel_away_in_the_middle_of_a_run", "d"),
    # the storage of the backups away, an update from the queue (DM-440)
    ("test_probe_DM_440_update_goes_with_the_storage_away", "d"),
    ("test_probe_DM_291_a_package_out_of_step_warns_and_the_run_is_green", "d"),
    # meet's pack 3: the clock of the runner said as it is; the provider's half;
    # the client's half, under its option, through the proxy
    ("test_probe_DM_353_the_clock_of_the_runner_is_said_as_it_is", "d"),
    ("test_probe_DM_296_the_provider_answers_its_consumer_s_key_alone", "d"),
    ("test_probe_DM_296_the_client_reaches_the_provider_under_its_option", "d"),
    # nginx of the box comes up with 127.0.0.2:443 taken
    ("test_probe_DM_374_the_edge_comes_up_with_127_0_0_2_443_taken", "d"),
    # h -- a job on every deploy, the passport the commit does not fit (DM-325:
    # refused before any stop), a test box on a tag and back to the branch
    # (DM-248), a failed job on the repeat (DM-126), seeds, a verb on a job and a
    # seam, gc of dangling images (DM-207), a privileged service behind a profile
    # (DM-182), then destroy and destroy --all
    ("test_tier3_a_job_runs_before_its_dependent_on_every_deploy", "h"),
    (
        "test_probe_DM_325_update_refused_by_product_fit_keeps_the_release_answering",
        "h",
    ),
    ("test_probe_DM_248_a_test_box_stands_on_a_tag", "h"),
    ("test_tier3_a_failed_job_runs_on_the_repeat", "h"),  # DM-126
    ("test_tier3_seed_resets_run_the_products_commands", "h"),  # DM-133
    ("test_tier3_a_verb_on_a_job_of_another_entry_and_a_seam_from_asked", "h"),
    ("test_tier3_gc_removes_a_dangling_image_and_measures_the_cache_in_bytes", "h"),
    ("test_tier3_a_privileged_service_behind_a_profile_never_comes_up", "h"),
    ("test_tier3_destroy_takes_the_blank_off_the_box", "h"),
    ("test_tier3_destroy_all_wipes_the_persistent_volume", "h"),
    # i -- the types (DM-63), alembic, a point of the product, a command of the
    # Panel's queue and a busy box that names it (DM-138), a stream through a path
    # of a route (DM-147), a body over the route's limit through a path (DM-267),
    # a route that opens its paths alone (DM-271), then what nginx serves (DM-185)
    # the first of i by its file: the code by passes of the Panel (DM-420)
    ("test_probe_DM_420_a_live_box_goes_over_to_passes", "i"),
    ("test_tier3_types_are_made_by_the_products_commands", "i"),  # DM-63
    ("test_tier3_alembic_runs_with_the_apps_environment", "i"),  # DM-124
    ("test_tier3_a_service_takes_a_point_of_the_product", "i"),  # DM-23
    ("test_tier3_a_command_runs_and_a_busy_box_names_it", "i"),
    ("test_probe_DM_147_sse_arrives_in_parts_through_the_path", "i"),
    ("test_probe_DM_267_a_body_over_the_route_s_limit_streams_through_the_path", "i"),
    ("test_probe_DM_271_only_the_paths_of_the_route_reach_the_app", "i"),
    ("test_probe_DM_185_served_is_the_file_after_renew", "i"),
    ("test_probe_DM_185_served_is_the_file_after_provided_changes", "i"),
    ("test_probe_DM_185_a_bad_provided_pair_leaves_the_working_one", "i"),
    ("test_probe_DM_185_renew_leaves_a_ca_certificate", "i"),
    # j -- a secret file, the data of a service, the project's verbs, logs and a
    # session, an update with nothing changed (DM-250), a domain of the product
    # routed into its dependency (DM-264), a command plan that prints no secret
    # of the box (DM-183), a build slot without a package, an entry named
    # frontend, and after it -- no deploy follows that entry -- first contact
    # (DM-143)
    ("test_tier3_a_secret_file_in_the_live_container", "j"),  # DM-145
    ("test_tier3_every_listed_service_reads_the_data", "j"),  # DM-100
    ("test_tier3_a_project_verb_runs_in_its_service", "j"),
    ("test_tier3_logs_restart_stop_start_and_a_read_only_session", "j"),
    ("test_probe_DM_250_an_update_with_nothing_changed_stops_nothing", "j"),
    ("test_probe_DM_264_a_route_of_the_product_into_its_dependency", "j"),
    ("test_tier3_a_command_plan_prints_no_secret_of_the_box", "j"),
    (
        "test_tier3_optional_build_slot_without_a_package_serves_the_repository_s_front",
        "j",
    ),
    ("test_tier3_an_entry_named_frontend_is_the_product_s_own", "j"),  # DM-102
    ("test_probe_DM_143_no_token_installs_the_machine_and_says_why", "j"),
    ("test_probe_DM_143_one_command_installs_registers_and_runs_the_agent", "j"),
    ("test_probe_DM_143_the_agent_service_survives_a_restart", "j"),
    ("test_probe_DM_241_one_command_and_the_panel_s_passport", "j"),
    ("test_probe_DM_143_a_used_token_is_refused", "j"),
    ("test_probe_DM_242_reconnect_after_destroy_all", "j"),
    # q -- install --restore: a dump of the old schema, migrate, the data (DM-87
    # A); its file (test_tier3_restore.py) runs before the others of the group
    ("test_probe_DM_87_an_old_schema_restores_and_migrates", "q"),
    # the move: data and files through backup and install --restore (DM-87 C)
    ("test_probe_DM_87_a_move_keeps_data_and_files", "q"),
    # the move through the Panel: backup given, fetched back (DM-228)
    ("test_probe_DM_228_a_move_through_the_panel", "q"),
    # a server without the machine: its dumps sealed, restored (DM-228 B4)
    ("test_probe_DM_228_a_backup_of_a_server_without_the_machine", "q"),
    # a persistent database under new secrets, from its dump alone (DM-405)
    ("test_probe_DM_405_a_persistent_database_moves_under_new_secrets", "q"),
    # q, on the box restored: a secret file's check, the command after a restore
    # (meet's pack 2), the blank with ports of its own and the server's IP
    # (DM-166, DM-348)
    ("test_probe_DM_351_a_broken_file_leaves_the_app_as_it_was", "q"),
    ("test_probe_DM_352_db_restore_runs_the_product_s_command", "q"),
    ("test_probe_DM_166_udp_to_a_published_port_of_the_box_answers", "q"),
    # DM-350: a deploy recreates only what changed; gc takes the old copies
    ("test_probe_DM_350_a_deploy_recreates_only_what_changed", "q"),
    # DM-364: a mark the box does not install is not in the state
    ("test_probe_DM_364_a_stack_the_box_does_not_install_is_not_in_the_state", "q"),
)

NEEDS_BOX = frozenset({"c", "h", "i", "j", "q"})
"""Groups whose tests need the blank installed by a fixture first."""

FIRST: tuple[str, ...] = (
    "test_tier3_the_whole_install_of_the_blank",
    "test_tier3_a_run_stopped_by_stop_run_runs_its_finally",
)
"""The tests that are the first of their group: each installs on a clean box,
and its group has no install of a fixture."""

LAST: tuple[str, ...] = (
    # it leaves the box half installed
    "test_probe_DM_24_sigkill_leaves_the_lock_to_the_grandchild",
    # the database at a head the blank at its pin does not know
    "test_probe_DM_141_no_verdict_lost_on_the_runner",
    "test_tier3_destroy_all_wipes_the_persistent_volume",
    # a CA's certificate, and a passport's copy that says letsencrypt
    "test_probe_DM_185_renew_leaves_a_ca_certificate",
    # it leaves the box destroyed and connected anew (DM-242; after the used
    # token of DM-143, which leaves the machine installed anew)
    "test_probe_DM_242_reconnect_after_destroy_all",
)
"""The tests that are the last of their group: no test of the group runs on
the box they leave. Since DM-367 only those whose box no other test may stand
on: a test that leaves a working box is followed by others."""

CHAINS: tuple[tuple[str, ...], ...] = (
    ("test_tier3_the_whole_install_of_the_blank",
     "test_tier3_the_new_health_of_the_blank_and_its_service"),
    # the cache's budget runs on the box reinstall left
    ("test_tier3_reinstall_keeps_the_persistent_volume",
     "test_tier3_gc_trims_the_build_cache_to_the_budget"),
    # the stop for migrate takes the database to a head the blank at its pin
    # does not know: nothing deploys that pin after it; the restore half-way
    # stands on the dump; the agent on the registration, part B on part A
    ("test_tier3_services_stopped_for_migrate_come_back",
     "test_tier3_a_dump_of_the_blank_restores_what_was_in_it",
     "test_tier3_a_restore_that_fails_half_way_leaves_the_database_as_it_was",
     "test_tier3_a_reset_of_the_blank_makes_its_database_new",
     # DM-186: the restore into a new database, the reset by the code's head
     "test_probe_DM_186_S9_an_older_dump_restores_the_database_it_was",
     "test_probe_DM_186_B12_a_reset_is_green_ahead_of_and_behind_the_code",
     "test_probe_DM_139_register_on_the_runner",
     "test_probe_DM_141_agent_on_the_runner",
     "test_probe_DM_141_no_verdict_lost_on_the_runner"),
    # each on the box the one before it left
    ("test_tier3_a_run_stopped_by_stop_run_runs_its_finally",
     "test_tier3_destroy_after_an_interrupted_install",
     "test_probe_DM_59_product_gets_the_seams_of_its_service_after_health",
     "test_tier3_every_journal_has_its_seq_and_its_end",
     "test_tier3_doctor_is_empty_with_the_apt_timers_on"),
    # after the verb on a job no passport is deployed over its lock
    ("test_tier3_a_verb_on_a_job_of_another_entry_and_a_seam_from_asked",
     "test_tier3_gc_removes_a_dangling_image_and_measures_the_cache_in_bytes",
     "test_tier3_a_privileged_service_behind_a_profile_never_comes_up",
     "test_tier3_destroy_takes_the_blank_off_the_box",
     "test_tier3_destroy_all_wipes_the_persistent_volume"),
    # each after the one before: self-signed, provided, a bad pair, a CA's
    ("test_probe_DM_185_served_is_the_file_after_renew",
     "test_probe_DM_185_served_is_the_file_after_provided_changes",
     "test_probe_DM_185_a_bad_provided_pair_leaves_the_working_one",
     "test_probe_DM_185_renew_leaves_a_ca_certificate"),
    # the entry named frontend stays on the box: no deploy follows it
    ("test_tier3_an_entry_named_frontend_is_the_product_s_own",
     "test_probe_DM_143_no_token_installs_the_machine_and_says_why",
     "test_probe_DM_143_one_command_installs_registers_and_runs_the_agent",
     "test_probe_DM_143_the_agent_service_survives_a_restart",
     "test_probe_DM_241_one_command_and_the_panel_s_passport",
     "test_probe_DM_143_a_used_token_is_refused",
     "test_probe_DM_242_reconnect_after_destroy_all"),
    # each leaves the box on a copy of the blank
    ("test_probe_DM_147_sse_arrives_in_parts_through_the_path",
     "test_probe_DM_267_a_body_over_the_route_s_limit_streams_through_the_path",
     "test_probe_DM_271_only_the_paths_of_the_route_reach_the_app"),
    # the state is read off a self-signed box; the other leaves it on
    # letsencrypt (DM-435)
    ("test_tier3_state_of_the_box_with_its_lock_held",
     "test_probe_DM_435_the_product_gets_the_person_s_address"),
)  # fmt: skip
"""The tests that stand on each other (DM-208): the tests of a chain are in
one group and run there one after another, in the order written -- no other
test of the group between two of them."""


def group_of(name: str) -> str:
    """The group of the test function ``name`` in ``GROUPS`` as it is when
    called; in no group or in two -- an error."""
    found = [group for test, group in GROUPS if test == name]
    if len(found) != 1:
        raise LookupError(f"{name}: in {len(found)} groups of tier3/groups.py")
    return found[0]


def select(names: Sequence[str], group: str) -> tuple[list[str], list[str]]:
    """``names`` of the collected tests (the function's, before any ``[``):
    those of ``group`` and the others. A test in no group or in two is an
    error, never a skip."""
    mine: list[str] = []
    others: list[str] = []
    for name in names:
        (mine if group_of(name.partition("[")[0]) == group else others).append(name)
    return mine, others


def keep_group(config: pytest.Config, items: list[pytest.Item]) -> None:
    """``pytest_collection_modifyitems`` of tier 3 (``tier3/conftest.py``):
    only the tests of this job's group, in the order of their files; a test
    in no group or in two is a usage error, not a skip (no quiet mode)."""
    group = str(config.getoption("--tier3-group"))
    import pytest

    try:
        mine, _ = select([item.name for item in items], group)
    except LookupError as error:
        raise pytest.UsageError(str(error)) from None
    if not mine:
        raise pytest.UsageError(f"tier 3 group {group!r} has no test")
    keep = [item for item in items if item.name in mine]
    config.hook.pytest_deselected(items=[i for i in items if i.name not in mine])
    items[:] = keep


def test_functions(directory: Path = HERE) -> list[str]:
    """Every top-level ``test*`` function of ``test_*.py``, by reading the
    files (no import, no collection)."""
    out: list[str] = []
    for path in sorted(directory.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        out += [
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test")
        ]
    return out


ALL = ("a", "b", "c", "d", "h", "i", "j", "q")
"""Every group: the jobs of a full run of tier 3."""

FULL_EVENTS = ("push", "workflow_dispatch", "schedule")
"""The events of a run of tier 3 the gate of a release takes, when it ran
every group: a push of every group (the release's commit is one), a run by
hand, the nightly run (DM-233) -- each of the commit it ran on. A pull
request's run is never one: it has no secrets, DM-10 does not run there."""

PLANNED = "${{ fromJSON(needs.plan.outputs.groups) }}"
"""``jobs.box.strategy.matrix.group`` of ``tier3.yml``: the groups ``plan``
gives (DM-125)."""


def matrix(workflow: Path = WORKFLOW) -> list[str]:
    """The groups the job ``box`` of ``tier3.yml`` can run: ``ALL``, when its
    matrix is the plan's; anything else in the workflow is no group at all."""
    import yaml

    document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    groups = document["jobs"]["box"]["strategy"]["matrix"]["group"]
    return list(ALL) if groups == PLANNED else []


NONE_PREFIXES = ("tests/", "contract/", "docs/")
"""Paths tier 3 does not run: tier 1, the contract's schemas (exports of the
models, checked by tier 1; the wheel holds the package alone), documents."""

NONE_FILES = frozenset({".github/workflows/ci.yml", ".github/workflows/release.yml"})


def groups_of_files(directory: Path = HERE) -> dict[str, set[str]]:
    """``tier3/test_*.py`` -> the groups of its tests (by ``GROUPS``)."""
    out: dict[str, set[str]] = {}
    for path in sorted(directory.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = [
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test")
        ]
        rel = f"tier3/{path.name}"
        out[rel] = {group for test, group in GROUPS if test in names}
    return out


Map = dict[str, set[str]]
"""A module of the machine (``pridem/<path>.py``) -> the groups whose probes
ran a line of it."""

MAP_FORM = 1
PACKAGE = "pridem/"


def read_map(document: object) -> Map | None:
    """The map of a full run (``tier3-map.json``, DM-233), or ``None`` -- not
    of its form: a form other than ``MAP_FORM``; a module not a ``.py`` of
    ``pridem/``; a module with no group or with a group not of ``ALL``; a
    group of ``ALL`` with no module at all (its probes measured nothing: the
    map is not to be believed). ``None`` is every group."""
    if not isinstance(document, dict) or document.get("form") != MAP_FORM:
        return None
    modules = document.get("modules")
    if not isinstance(modules, dict) or not modules:
        return None
    out: Map = {}
    for module, groups in modules.items():
        if not (isinstance(module, str) and module.startswith(PACKAGE)):
            return None
        if not module.endswith(".py") or not isinstance(groups, list) or not groups:
            return None
        if not all(isinstance(g, str) and g in ALL for g in groups):
            return None
        out[module] = set(groups)
    if {g for groups in out.values() for g in groups} != set(ALL):
        return None
    return out


def affected(
    paths: Sequence[str] | None,
    files: Mapping[str, set[str]],
    modules: Map | None = None,
    deleted: Sequence[str] = (),
) -> list[str]:
    """The groups a push runs for the files it changed (DM-125); ``None`` --
    the change is not known (a first push, a lost ``before``): every group. A
    file of tier 3 -- its groups; tier 1, documents, schemas -- none; a module
    of the machine in the map of the newest full run (``modules``, DM-233) --
    the groups whose probes ran it; anything else -- every group: a module
    not in the map, a file of ``pridem/`` that is no ``.py``, one ``deleted``,
    no map at all, an unknown path are never fewer checks."""
    if paths is None:
        return list(ALL)
    found: set[str] = set()
    for path in paths:
        if path.endswith(".md") or path.startswith(NONE_PREFIXES) or path in NONE_FILES:
            continue
        if path in files:
            found |= files[path] or set(ALL)
            continue
        if modules is not None and path not in deleted and path in modules:
            found |= modules[path]
            continue
        found |= set(ALL)
    return [group for group in ALL if group in found]


def modules_of(report: Mapping[str, object]) -> list[str]:
    """The modules of ``pridem/`` a group's probes ran: the files of a report
    of coverage (``coverage json``) where a function or a method ran a line,
    as paths of the repository -- the machine's venv and the probes' checkout
    alike, by the ``[paths]`` of the run's coveragerc. The lines a module runs
    when it is imported are not a run of it: ``pridem``'s command line
    imports every verb, so by them every module would run in every group
    (measured: ``pridem version`` imports 92 modules and runs a function of
    15). A module whose module-level code alone changes is in the groups that
    ran its functions; one whose functions ran nowhere is in no group, so
    every group runs for it."""
    files = report.get("files")
    if not isinstance(files, dict):
        raise ValueError("a report of coverage without its files")
    out: set[str] = set()
    for name, data in files.items():
        regions = data.get("functions") if isinstance(data, dict) else None
        if not isinstance(regions, dict):
            raise ValueError(f"a report of coverage without functions: {name}")
        ran = any(
            function and isinstance(region, dict) and region.get("executed_lines")
            for function, region in regions.items()
        )
        at = str(name).replace("\\", "/").rfind(PACKAGE)
        if ran and at >= 0 and str(name).endswith(".py"):
            out.add(str(name)[at:])
    return sorted(out)


def build_map(groups: Mapping[str, Sequence[str]], commit: str) -> dict[str, object]:
    """``tier3-map.json`` of a full run: ``groups`` -- each group of ``ALL``
    and the modules its probes ran. A group missing, or one with no module,
    is no map -- a measure that did not happen is not "this group runs
    nothing"."""
    missing = [g for g in ALL if not groups.get(g)]
    if missing:
        raise ValueError(f"no modules of group(s) {', '.join(missing)}: no map")
    modules: dict[str, list[str]] = {}
    for group in ALL:
        for module in groups[group]:
            modules.setdefault(module, []).append(group)
    return {
        "form": MAP_FORM,
        "commit": commit,
        "modules": dict(sorted(modules.items())),
    }


def full_run(
    runs: Sequence[Mapping[str, object]],
    jobs: Mapping[int, Sequence[Mapping[str, object]]],
) -> tuple[bool, str]:
    """The gate of a release (DM-125): of the runs of tier 3 on the commit --
    of ``FULL_EVENTS`` (the nightly one since DM-233) -- those that ran every
    group; the newest of them must have ended green. A run of some groups is
    never a release's; a red full run after a green one refuses, as the newest
    run did before."""

    def number(run: Mapping[str, object]) -> int:
        value = run.get("run_number")
        return value if isinstance(value, int) else -1

    def full(run: Mapping[str, object]) -> bool:
        run_id = run.get("id")
        names = {
            str(job.get("name"))
            for job in (jobs.get(run_id, ()) if isinstance(run_id, int) else ())
        }
        return all(f"box ({group})" in names for group in ALL)

    found = [run for run in runs if run.get("event") in FULL_EVENTS and full(run)]
    if not found:
        return False, "has no run of every group on this commit"
    last = max(found, key=number)
    state = (
        last.get("conclusion")
        if last.get("status") == "completed"
        else last.get("status")
    )
    if state != "success":
        return False, f"in full on this commit is {state}: {last.get('html_url')}"
    return True, f"in full on this commit is green: {last.get('html_url')}"


Stands = tuple[Sequence[str], Sequence[str], Sequence[Sequence[str]]]
"""``FIRST``, ``LAST`` and ``CHAINS``, as ``stands`` reads them."""


def stands(
    tests: Sequence[str],
    groups: Sequence[tuple[str, str]],
    tables: Stands,
) -> list[str]:
    """What breaks ``FIRST``, ``LAST`` and ``CHAINS`` of ``tables``. ``tests``
    -- every test in the order of the files, which is the order a group runs
    its own in. A test of a table that is in no group, or in two, is said by
    ``problems`` already and is passed over here."""
    first, last, chains = tables
    out: list[str] = []
    group = {name: g for name, g in groups}
    once = {name for name in tests if sum(1 for n, _ in groups if n == name) == 1}
    ran: dict[str, list[str]] = {}
    for name in tests:
        if name in once:
            ran.setdefault(group[name], []).append(name)
    for table, names in (("FIRST", first), ("LAST", last)):
        for name in dict.fromkeys(names):
            if list(names).count(name) > 1:
                out.append(f"{name}: twice in {table}")
            if name not in tests:
                out.append(f"{name}: in {table}, and no such test")
    for name in first:
        if name in once and ran[group[name]][0] != name:
            before = ran[group[name]][0]
            out.append(f"{name}: not the first of group {group[name]} -- {before} is")
    for name in last:
        if name in once and ran[group[name]][-1] != name:
            after = ran[group[name]][-1]
            out.append(f"{name}: not the last of group {group[name]} -- {after} is")
    for chain in chains:
        if len(chain) < 2:
            out.append(f"a chain of {len(chain)}: {', '.join(chain) or 'no test'}")
            continue
        missing = [name for name in chain if name not in tests]
        out += [f"{name}: in a chain, and no such test" for name in missing]
        if missing or any(name not in once for name in chain):
            continue
        home = group[chain[0]]
        apart = [name for name in chain if group[name] != home]
        if apart:
            out += [
                f"{name}: in group {group[name]}, its chain in group {home}"
                for name in apart
            ]
            continue
        mine = ran[home]
        for one, two in zip(chain, chain[1:], strict=False):
            gap = mine.index(two) - mine.index(one)
            if gap < 1:
                out.append(f"{two}: runs before {one} of its chain")
            elif gap > 1:
                between = mine[mine.index(one) + 1]
                out.append(f"{between}: between {one} and {two} of a chain")
    return out


def problems(
    tests: Sequence[str],
    groups: Sequence[tuple[str, str]],
    jobs: Sequence[str],
    tables: Stands | None = None,
) -> list[str]:
    """What breaks "each test in exactly one group, each group a job", and
    what breaks ``tables`` -- by default ``FIRST``, ``LAST`` and ``CHAINS``."""
    out: list[str] = []
    for test in tests:
        count = sum(1 for name, _ in groups if name == test)
        if count == 0:
            out.append(f"{test}: in no group")
        elif count > 1:
            out.append(f"{test}: in {count} groups")
    out += [f"{name}: no such test" for name, _ in groups if name not in tests]
    named = {group for _, group in groups}
    out += [f"group {g}: no job in tier3.yml" for g in sorted(named - set(jobs))]
    out += [f"job {g}: no test in tier3/groups.py" for g in jobs if g not in named]
    return out + stands(tests, groups, tables or (FIRST, LAST, CHAINS))


def ran_full(
    runs: Sequence[Mapping[str, object]],
    jobs: Mapping[int, Sequence[Mapping[str, object]]],
    this_run: int,
) -> bool:
    """Whether the commit has a full run already -- of ``FULL_EVENTS``, every
    group, ended (green or red), not ``this_run``: the nightly run goes only
    when the head of ``main`` moved since one (DM-233). A run still going, or
    cancelled before its groups, is none."""
    for run in runs:
        if run.get("id") == this_run or run.get("event") not in FULL_EVENTS:
            continue
        if run.get("status") != "completed":
            continue
        run_id = run.get("id")
        names = {
            str(job.get("name"))
            for job in (jobs.get(run_id, ()) if isinstance(run_id, int) else ())
            if job.get("conclusion") in ("success", "failure")
        }
        if all(f"box ({group})" in names for group in ALL):
            return True
    return False


def check() -> int:
    tests, jobs = test_functions(), matrix()
    found = problems(tests, GROUPS, jobs)
    for line in found:
        print(line, file=sys.stderr)
    if not found:
        print(f"tier 3: {len(tests)} test functions, each in one of {len(jobs)} groups")
    return 1 if found else 0


Rows = list[tuple[str, str]]
Case = tuple[list[str], Rows, list[str]] | tuple[list[str], Rows, list[str], Stands]
Plant = Callable[[list[str], Rows, list[str]], Case]


def _no_group(t: list[str], g: Rows, j: list[str]) -> Case:
    return [*t, "test_planted_without_a_group"], g, j


def _two_groups(t: list[str], g: Rows, j: list[str]) -> Case:
    return t, [*g, (t[0], "b" if g[0][1] != "b" else "a")], j


def _row_without_test(t: list[str], g: Rows, j: list[str]) -> Case:
    return t, [*g, ("test_planted_renamed_away", g[0][1])], j


def _group_without_job(t: list[str], g: Rows, j: list[str]) -> Case:
    return t, g, [x for x in j if x != g[0][1]]


def _job_without_tests(t: list[str], g: Rows, j: list[str]) -> Case:
    return t, g, [*j, "z"]


PLANTED = "test_planted_by_the_selftest"


def _moved(g: Rows, name: str, to: str) -> Rows:
    return [(test, to if test == name else group) for test, group in g]


def _chain_apart(t: list[str], g: Rows, j: list[str]) -> Case:
    """The middle of a chain in another group: neither first nor last of any."""
    return t, _moved(g, CHAINS[2][2], "a"), j


def _chain_out_of_order(t: list[str], g: Rows, j: list[str]) -> Case:
    """Two tests of a chain change places in the files."""
    one, two = t.index(CHAINS[2][0]), t.index(CHAINS[2][1])
    swapped = list(t)
    swapped[one], swapped[two] = swapped[two], swapped[one]
    return swapped, g, j


def _test_inside_a_chain(t: list[str], g: Rows, j: list[str]) -> Case:
    """A new test of the group, in the files between two of its chain."""
    at = t.index(CHAINS[2][2])
    home = dict(g)[CHAINS[2][2]]
    return [*t[:at], PLANTED, *t[at:]], [*g, (PLANTED, home)], j


def _after_the_last(t: list[str], g: Rows, j: list[str]) -> Case:
    """A new test at the end of the files, in the group of ``LAST[0]``."""
    return [*t, PLANTED], [*g, (PLANTED, dict(g)[LAST[0]])], j


def _before_the_first(t: list[str], g: Rows, j: list[str]) -> Case:
    """A new test at the start of the files, in the group of ``FIRST[0]``."""
    return [PLANTED, *t], [*g, (PLANTED, dict(g)[FIRST[0]])], j


def _chain_of_one(t: list[str], g: Rows, j: list[str]) -> Case:
    return t, g, j, (FIRST, LAST, [*CHAINS, (t[0],)])


def _table_names_no_test(t: list[str], g: Rows, j: list[str]) -> Case:
    return t, g, j, (FIRST, [*LAST, "test_planted_renamed_away"], CHAINS)


DEFECTS: dict[str, Plant] = {
    "a test in no group": _no_group,
    "a test in two groups": _two_groups,
    "a row with no test": _row_without_test,
    "a group with no job": _group_without_job,
    "a job with no tests": _job_without_tests,
    "a chain in two groups": _chain_apart,
    "a chain out of its order": _chain_out_of_order,
    "a test between two of a chain": _test_inside_a_chain,
    "a test after the last of its group": _after_the_last,
    "a test before the first of its group": _before_the_first,
    "a chain of one test": _chain_of_one,
    "a table that names no test": _table_names_no_test,
}


def selftest() -> int:
    """The real table must pass; each planted defect must not."""
    tests, jobs = test_functions(), matrix()
    if problems(tests, GROUPS, jobs):
        print("selftest: the real table does not pass", file=sys.stderr)
        return 1
    passed = []
    for name, plant in DEFECTS.items():
        found = problems(*plant(list(tests), list(GROUPS), list(jobs)))
        if found:
            print(f"selftest: {name!r} refused: {found[0]}")
        else:
            passed.append(name)
    passed += _map_selftest()
    for name in passed:
        print(f"selftest: planted defect {name!r} passed", file=sys.stderr)
    return 1 if passed else 0


def _map_selftest() -> list[str]:
    """Each planted defect of the map gives every group, the pair gives one."""
    module = "pridem/steps/ssl.py"
    good: dict[str, object] = {
        "form": MAP_FORM,
        "commit": "c",
        "modules": {module: ["i"], "pridem/cli.py": list(ALL)},
    }
    files = groups_of_files()
    every = list(ALL)
    if affected([module], files, read_map(good)) != ["i"]:
        print("selftest: the map's pair does not narrow", file=sys.stderr)
        return ["the map's pair"]
    planted: dict[str, tuple[list[str], object, list[str]]] = {
        "a module with no group": (
            [module],
            {**good, "modules": {module: [], "pridem/cli.py": every}},
            [],
        ),
        "a group with no module": (
            [module],
            {**good, "modules": {module: ["i"], "pridem/cli.py": every[:-1]}},
            [],
        ),
        "a path the map does not know": (["pridem/steps/new.py"], good, []),
        "no map": ([module], None, []),
        "a map not of its form": ([module], {**good, "form": 0}, []),
        "a module deleted": ([module], good, [module]),
    }
    passed = []
    for name, (paths, document, deleted) in planted.items():
        if affected(paths, files, read_map(document), deleted) == every:
            print(f"selftest: {name!r} refused: every group")
        else:
            passed.append(name)
    return passed


def _lines(path: str | None) -> list[str]:
    if path is None:
        return []
    return [line for line in Path(path).read_text().splitlines() if line]


def _read_map_file(path: str | None) -> Map | None:
    """The map the plan downloaded, or ``None`` -- none, unreadable, not of
    its form: every group for a module of the machine; said in the log."""
    if path is None or not Path(path).is_file():
        print("plan: no map of a full run -- a module of pridem/ runs every group",
              file=sys.stderr)  # fmt: skip
        return None
    try:
        found = read_map(json.loads(Path(path).read_text()))
    except ValueError:
        found = None
    if found is None:
        print("plan: the map is not of its form -- every group", file=sys.stderr)
    return found


def _affected(
    paths_file: str | None, map_file: str | None = None, deleted_file: str | None = None
) -> int:
    """``plan`` of ``tier3.yml``: the groups as JSON on stdout, the reason of
    each on stderr (the run's log)."""
    files = groups_of_files()
    modules = _read_map_file(map_file)
    deleted = _lines(deleted_file)
    if paths_file is None:
        paths = None
        print("plan: the change is not known -- every group", file=sys.stderr)
    else:
        paths = _lines(paths_file)
        for path in paths:
            one = affected([path], files, modules, deleted)
            print(f"plan: {path} -> {one or 'none'}", file=sys.stderr)
    print(json.dumps(affected(paths, files, modules, deleted)))
    return 0


def _modules_of(group: str, report_json: str, out: str) -> int:
    """A group's modules (``coverage json`` -> ``coverage-<group>.json``)."""
    found = modules_of(json.loads(Path(report_json).read_text()))
    Path(out).write_text(json.dumps({"group": group, "modules": found}))
    print(f"group {group}: {len(found)} modules of pridem/ ran")
    return 0


def _map_of(directory: str, out: str, commit: str) -> int:
    """``tier3-map.json`` of the groups' files of a full run."""
    groups: dict[str, list[str]] = {}
    for path in sorted(Path(directory).rglob("coverage-*.json")):
        one = json.loads(path.read_text())
        groups[str(one["group"])] = list(one["modules"])
    document = build_map(groups, commit)
    Path(out).write_text(json.dumps(document, indent=1))
    print(f"tier3-map: {len(document['modules'])} modules, commit {commit}")  # type: ignore[arg-type]
    return 0


def _full_run(runs_json: str, jobs_dir: str) -> int:
    """The gate of a release (``release.yml``)."""
    runs = json.loads(Path(runs_json).read_text())["workflow_runs"]
    jobs = {
        int(path.stem): json.loads(path.read_text())["jobs"]
        for path in Path(jobs_dir).glob("*.json")
    }
    green, said = full_run(runs, jobs)
    if not green:
        print(f"tier3.yml {said} -- run it in full (Run workflow): no release")
        return 1
    print(f"tier3.yml {said}")
    return 0


def _ran_full(runs_json: str, jobs_dir: str, this_run: str) -> int:
    """The nightly run's question (``tier3.yml`` ``plan``): prints ``true``
    when the commit has a full run already, else ``false``."""
    runs = json.loads(Path(runs_json).read_text())["workflow_runs"]
    jobs = {
        int(path.stem): json.loads(path.read_text())["jobs"]
        for path in Path(jobs_dir).glob("*.json")
    }
    print("true" if ran_full(runs, jobs, int(this_run)) else "false")
    return 0


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="python tier3/groups.py")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument(
        "--affected", nargs="?", const="", default=None, metavar="PATHS"
    )
    parser.add_argument("--map", default=None, metavar="MAP_JSON")
    parser.add_argument("--deleted", default=None, metavar="PATHS")
    parser.add_argument("--modules-of", nargs=3, metavar=("GROUP", "REPORT", "OUT"))
    parser.add_argument("--map-of", nargs=3, metavar=("DIR", "OUT", "COMMIT"))
    parser.add_argument("--full-run", nargs=2, metavar=("RUNS_JSON", "JOBS_DIR"))
    parser.add_argument(
        "--ran-full", nargs=3, metavar=("RUNS_JSON", "JOBS_DIR", "THIS_RUN")
    )
    args = parser.parse_args(argv)
    if args.full_run:
        return _full_run(*args.full_run)
    if args.ran_full:
        return _ran_full(*args.ran_full)
    if args.affected is not None:
        return _affected(args.affected or None, args.map, args.deleted)
    if args.modules_of:
        return _modules_of(*args.modules_of)
    if args.map_of:
        return _map_of(*args.map_of)
    return selftest() if args.selftest else check()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
