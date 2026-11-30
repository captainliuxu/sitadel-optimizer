#!/usr/bin/env python
# -*- coding:utf-8 -*-
#
# @name:    Sitadel - Web Application Security Scanner
# @repo:    https://github.com/shenril/Sitadel
# @author:  Shenril
# @license: See the file 'LICENSE.txt'

import argparse
import sys
import signal
import threading
from datetime import datetime
from sitadel import __version__
from sitadel.config import settings
from sitadel.config.settings import Risk
from sitadel.request.request import SingleRequest
from sitadel.utils import banner, manager, output, validator
from sitadel.utils.capabilities import Capabilities
from sitadel.utils.container import Services
from sitadel.model import TargetProfile
from sitadel.modules.discovery import discover as discover_api
from sitadel.report import Findings, write_report
from sitadel.report.aggregate import aggregate_site, summarize
from sitadel.report.scoring import score_findings
from sitadel.storage import (
    compare as compare_scans,
    latest_scan_id,
    list_scans,
    load_findings,
    save_scan,
    summary_line,
)
from sitadel.request.auth import Authenticator
from sitadel.utils.datastore import Datastore
from sitadel.utils.events import EventBus, Phase, RiskLevel
from sitadel.utils.logs import setup_logging
from sitadel.utils.metrics import Metrics
from sitadel.utils.output import Output


class Sitadel(object):
    bn = banner.Banner()
    ma = manager
    url = None

    def main(self):
        parser = argparse.ArgumentParser(
            formatter_class=argparse.ArgumentDefaultsHelpFormatter,
            usage=self.bn.banner(),
        )
        # Prepare the possible values for risk levels
        risk_values = [r.value for r in Risk]
        # Add arguments
        parser.add_argument("url", nargs="?",
                            help="URL of the website to scan (omit with --list)")
        parser.add_argument(
            "-r",
            "--risk",
            type=int,
            help="Level of risk allowed for the scan",
            choices=risk_values,
        )
        parser.add_argument(
            "-ua",
            "--user-agent",
            default=f"Sitadel {__version__}",
            help="User-agent to set for the scan requests",
        )
        parser.add_argument(
            "--redirect",
            dest="redirect",
            help="Whether or not the scan should follow redirection",
            action="store_true",
        )
        parser.add_argument(
            "--no-redirect",
            dest="redirect",
            help="Whether or not the scan should follow redirection",
            action="store_false",
        )
        parser.set_defaults(redirect=True)
        parser.add_argument(
            "-t",
            "--timeout",
            type=int,
            default=30,
            help="Timeout to set for the scan HTTP requests",
        )
        parser.add_argument(
            "-c", "--cookie", help="Cookie to set for the scan HTTP requests"
        )
        parser.add_argument(
            "-p", "--proxy", help="Proxy to set for the scan HTTP requests"
        )
        parser.add_argument(
            "--random-agent",
            dest="random_agent",
            action="store_true",
            help="Use a random User-Agent for each scan request",
        )
        parser.add_argument(
            "--verify",
            dest="verify",
            action="store_true",
            help="Verify the server's TLS certificate (off by default)",
        )
        parser.add_argument(
            "--rate-limit",
            dest="rate_limit",
            type=float,
            default=None,
            help="Max requests per second across the whole scan "
                 "(0 = unlimited; overrides http.rate_limit in the config)",
        )
        parser.add_argument(
            "--scope-host",
            dest="scope_hosts",
            action="append",
            help="Extra in-scope host to allow requests to (repeatable); the "
                 "target host is always in scope",
        )
        # Authentication options
        parser.add_argument(
            "--auth-basic", help="HTTP Basic credentials as user:password"
        )
        parser.add_argument(
            "--auth-bearer", help="Bearer token to send in the Authorization header"
        )
        parser.add_argument(
            "-H",
            "--header",
            dest="headers",
            action="append",
            help="Extra header 'Name: Value' (repeatable), e.g. an API key",
        )
        parser.add_argument(
            "--login-url", help="URL to POST credentials to for form login"
        )
        parser.add_argument(
            "--login-data",
            help="Form login body, e.g. 'username=admin&password=secret'",
        )
        parser.add_argument(
            "--csrf-field",
            help="Name of a hidden CSRF field to read from the login page",
        )
        parser.add_argument(
            "--logged-in-check",
            help="String expected on authenticated pages (drives re-auth)",
        )
        parser.add_argument(
            "--no-discovery",
            dest="discovery",
            action="store_false",
            help="Disable API-first discovery (OpenAPI/Swagger + REST probing)",
        )
        parser.set_defaults(discovery=True)
        parser.add_argument(
            "-f", "--fingerprint", nargs="+", help="Fingerprint modules to activate"
        )
        parser.add_argument(
            "-a", "--attack", nargs="+", help="Attack modules to activate"
        )
        parser.add_argument(
            "--config", help="Path to the config file", default="config/config.yml"
        )
        parser.add_argument(
            "-o", "--output", help="Path to write the findings report to"
        )
        parser.add_argument(
            "--format",
            dest="report_format",
            choices=["stdout", "json", "html", "sarif"],
            default="stdout",
            help="Report format for the findings (default: stdout only)",
        )
        parser.add_argument(
            "--aggregate",
            dest="aggregate",
            choices=["endpoint", "site"],
            default="site",
            help="Report granularity: 'endpoint' keeps one row per affected page, "
                 "'site' collapses a repeated issue into one row listing the "
                 "pages it affects",
        )
        parser.add_argument(
            "--db",
            dest="db",
            default="sitadel.db",
            help="SQLite file used by --save/--list/--compare",
        )
        parser.add_argument(
            "--save",
            dest="save",
            action="store_true",
            help="Store this scan in the database (history + comparison)",
        )
        parser.add_argument(
            "--list",
            dest="list",
            action="store_true",
            help="List stored scans and exit (no target needed)",
        )
        parser.add_argument(
            "--compare",
            dest="compare",
            type=int,
            metavar="ID",
            help="After scanning, compare with stored scan ID (0 = the one "
                 "immediately before this run)",
        )
        parser.add_argument(
            "--json-legacy",
            dest="json_legacy",
            action="store_true",
            help="Emit the legacy bare-array JSON instead of the versioned "
                 "envelope (which adds tool/scan metadata including metrics)",
        )
        parser.add_argument(
            "--tui",
            dest="tui",
            action="store_true",
            help="Show a live TUI dashboard (requires a real terminal)",
        )
        parser.add_argument(
            "-v",
            "--verbosity",
            action="count",
            default=0,
            help="Increase output verbosity",
        )
        parser.add_argument("--version", action="version", version=self.bn.version())
        args = parser.parse_args()

        # History listing needs no target, so it short-circuits before any scan
        # setup. Every other path still requires a URL.
        if getattr(args, "list", False):
            self._list_scans(args.db)
            return
        if not args.url:
            parser.error("需要目标 URL（或用 --list 查看历史扫描）")

        # Decide the front-end. The live TUI runs only when explicitly requested
        # *and* attached to a real terminal (piped/CI runs fall back to stdout).
        # The scan engine is identical either way; the TUI is just a consumer of
        # the same event/finding stream, so it runs in a background worker while
        # the dashboard owns the main thread.
        use_tui = bool(getattr(args, "tui", False)) and sys.stdout.isatty()
        if use_tui:
            from sitadel.tui import run_tui

            bus = EventBus()
            cancel = threading.Event()
            Services.register("events", bus)
            Services.register("cancel", cancel)
            target = str(validator.validate_target(args.url))

            def reporter(fmt: str):
                """Write the collected findings in ``fmt``; return (path, n)."""
                findings = Services.get("findings").all()
                if getattr(args, "aggregate", "site") == "site":
                    findings = aggregate_site(findings)
                scoring = score_findings(findings)
                path = args.output or f"sitadel-report.{fmt}"
                try:
                    meta = self._report_meta(Services.get("metrics"), scoring)
                except NameError:
                    meta = None
                write_report(findings, fmt, path, meta=meta)
                return path, len(findings)

            # Auto-prompt for a format at the end only when one wasn't already
            # requested on the command line (that path writes the report itself).
            run_tui(
                lambda: self._execute(args, quiet=True), bus, target, cancel,
                reporter=reporter,
                auto_export=(args.report_format == "stdout"),
            )
        else:
            self._execute(args, quiet=False)

    def _phase(self, name: str) -> None:
        """Announce a scan phase to the event bus (no-op without a TUI)."""
        try:
            Services.get("events").publish(Phase(name))
        except NameError:
            pass

    def _announce_risk(self) -> None:
        """Announce the configured risk level to the event bus (TUI header)."""
        try:
            bus = Services.get("events")
        except NameError:
            return
        risk = Risk(int(settings.risk))
        bus.publish(RiskLevel(risk.value, risk.name))

    def _execute(self, args, quiet: bool = False):
        # Verify the target URL
        self.url = validator.validate_target(args.url)

        # Reading configuration
        settings.from_yaml(args.config)
        if args.risk is not None:
            settings.risk = Risk(args.risk)
        self._announce_risk()

        # Setting up the logger
        logger = setup_logging(args.verbosity)

        # HTTP tuning: CLI flags win, else the config's optional ``http`` block,
        # else safe defaults (unlimited rate; scope restricted to the target).
        http_cfg = getattr(settings, "http", None) or {}
        rate_limit = (
            args.rate_limit if args.rate_limit is not None
            else http_cfg.get("rate_limit", 0)
        )
        scope_hosts = list(http_cfg.get("scope_hosts", []) or [])
        if args.scope_hosts:
            scope_hosts.extend(args.scope_hosts)

        # Register services
        Services.register("datastore", Datastore(settings.datastore))
        Services.register("logger", logger)
        Services.register("output", Output(args.verbosity, quiet=quiet))
        Services.register("findings", Findings())
        Services.register("profile", TargetProfile())
        Services.register("metrics", Metrics())
        Services.register("capabilities", Capabilities())
        metrics = Services.get("metrics")
        Services.register(
            "request_factory",
            SingleRequest(
                url=self.url,
                agent=args.user_agent,
                proxy=args.proxy,
                redirect=args.redirect,
                timeout=args.timeout,
                random_agent=args.random_agent,
                verify=args.verify,
                rate_limit=rate_limit,
                scope_hosts=scope_hosts,
            ),
        )

        # Configure authentication (if any) and log in before scanning so all
        # phases run as an authenticated user.
        authenticator = Authenticator.from_options(
            basic=args.auth_basic,
            bearer=args.auth_bearer,
            headers=args.headers,
            login_url=args.login_url,
            login_data=args.login_data,
            csrf_field=args.csrf_field,
            logged_in_check=args.logged_in_check,
        )
        if authenticator is not None:
            request_factory = Services.get("request_factory")
            request_factory.set_authenticator(authenticator)
            if authenticator.has_login:
                request_factory.login()
                probe = request_factory.send(url=self.url, method="GET")
                if authenticator.looks_logged_out(probe):
                    Services.get("output").error(
                        "Login may have failed: the 'logged-in' check did not "
                        "match after authenticating."
                    )
                else:
                    Services.get("output").info("Authenticated to the target.")

        # Display target and scan starting time (the TUI renders its own header).
        if not quiet:
            self.bn.preamble(self.url)
        try:
            # Run the fingerprint modules
            self._phase("fingerprint")
            with metrics.phase("fingerprint"):
                self.ma.fingerprints(
                    args.fingerprint,
                    self.url,
                    args.cookie,
                )

            # Show the assembled target profile that will drive attack selection
            profile = Services.get("profile")
            if profile.technologies:
                Services.get("output").info(f"Target profile: {profile.summary()}")

            # Run the crawler to discover urls
            self._phase("crawl")
            with metrics.phase("crawl"):
                discovered_urls = self.ma.crawler(self.url, args.user_agent)

            # Record the crawl surface. The count goes to console + file; the
            # full list is file-only (-v) so the log lets you review every path
            # discovered before any attack is launched, without flooding stdout.
            output_svc = Services.get("output")
            output_svc.info(
                f"Crawler discovered {len(discovered_urls)} URL(s)"
            )
            for discovered in discovered_urls:
                output_svc.trace(f"Crawled URL: {discovered}")

            # API-first discovery: enumerate API endpoints from an OpenAPI/
            # Swagger spec (or detect a REST surface) and register them as
            # injectable targets so body injection reaches JSON/XML endpoints.
            # HTML-only targets expose no spec, so this is a clean no-op there.
            if args.discovery:
                api_targets = discover_api(
                    self.url,
                    Services.get("request_factory"),
                    profile=Services.get("profile"),
                    output=output_svc,
                )
                if api_targets:
                    Services.register("api_targets", api_targets)
                    output_svc.info(
                        f"API discovery added {len(api_targets)} endpoint "
                        f"target(s) for injection"
                    )

            # Hotfix on KeyboardInterrupt being redirected to scrapy crawler
            # process. ``signal.signal`` only works on the main thread, and in
            # TUI mode the scan runs in a worker thread — skip it there.
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, signal.default_int_handler)

            # Run the attack modules on discovered urls
            self._phase("attack")
            with metrics.phase("attack"):
                self.ma.attacks(args.attack, self.url, discovered_urls)
        except KeyboardInterrupt:
            raise
        finally:
            # Build the reported view once: aggregate across URLs if requested,
            # then score it. Console findings were already printed live by
            # Output.finding; this affects the file report and the summary lines.
            findings = Services.get("findings").all()
            view = findings
            if getattr(args, "aggregate", "site") == "site":
                view = aggregate_site(findings)
                stats = summarize(view)
                Services.get("output").info(
                    "Aggregated %d finding(s) into %d site-level entries "
                    "across %d page(s)"
                    % (len(findings), stats["entries"], stats["affected_urls"])
                )
            scoring = score_findings(view)
            Services.get("output").info(
                "Risk score: %.1f/100 (%s)"
                % (scoring["score"], scoring["band"])
            )
            self._print_metrics(metrics)
            self._report_skips()

            meta = self._report_meta(metrics, scoring)
            scan_id = None
            if getattr(args, "save", False):
                scan_id = self._persist(args.db, meta, view)
            if getattr(args, "compare", None) is not None:
                self._compare(args.db, args.compare, view, scan_id)

            if args.report_format != "stdout":
                path = args.output or f"sitadel-report.{args.report_format}"
                legacy = getattr(args, "json_legacy", False)
                write_report(view, args.report_format, path,
                             meta=None if legacy else meta)
                Services.get("output").info(
                    f"Wrote {len(view)} finding(s) to {path}"
                )
            if not quiet:
                self.bn.postscript()

    # -- persistence helpers ------------------------------------------------
    @staticmethod
    def _out():
        """Console output that also works before a scan registers services.

        ``--list`` runs without any scan setup, so it cannot assume the
        ``output`` service exists.
        """
        try:
            return Services.get("output")
        except NameError:
            return output.Output()

    def _scan_urls(self):
        """Crawled page URLs, when the crawl phase captured them."""
        try:
            return list(Services.get("page_headers").keys())
        except NameError:
            return []

    def _persist(self, db_path, meta, findings):
        """Store the scan; a storage failure must not lose the scan itself."""
        output = Services.get("output")
        try:
            scan_id = save_scan(db_path, meta=meta, findings=findings,
                                urls=self._scan_urls())
        except Exception as err:  # sqlite3.Error, OSError, ...
            output.error("保存扫描结果失败（%s）：%s" % (db_path, err))
            return None
        output.info("已保存为扫描 #%d → %s" % (scan_id, db_path))
        return scan_id

    def _list_scans(self, db_path):
        output = self._out()
        try:
            rows = list_scans(db_path)
        except Exception as err:
            output.error("读取扫描历史失败（%s）：%s" % (db_path, err))
            return
        if not rows:
            output.info("没有历史扫描记录（%s）" % db_path)
            return
        output.info("%-5s %-34s %-20s %8s %7s" % ("ID", "目标", "完成时间", "发现数", "风险分"))
        for row in rows:
            output.info("%-5d %-34s %-20s %8s %7s" % (
                row["id"], (row["target"] or "")[:34],
                (row["finished_at"] or "")[:19],
                row["total_findings"] if row["total_findings"] is not None else "-",
                row["risk_score"] if row["risk_score"] is not None else "-",
            ))

    def _compare(self, db_path, requested_id, findings, current_scan_id):
        """Diff this run against a stored one and print the result."""
        output = self._out()
        previous_id = requested_id
        if previous_id <= 0:
            # "the one before this run": newest stored id that is not ourselves.
            candidate = latest_scan_id(db_path)
            if candidate is not None and candidate == current_scan_id:
                rows = list_scans(db_path, limit=2)
                candidate = rows[1]["id"] if len(rows) > 1 else None
            previous_id = candidate
        if not previous_id:
            output.error("没有可对比的历史扫描，请先用 --save 保存一次")
            return

        try:
            previous = load_findings(db_path, previous_id)
        except Exception as err:
            output.error("读取扫描 #%s 失败：%s" % (previous_id, err))
            return

        diff = compare_scans(previous, findings)
        output.info("与扫描 #%d 对比：%s" % (previous_id, summary_line(diff)))
        for finding in diff["new"][:10]:
            output.info("  [新增] %s  %s" % (
                finding.severity.value if hasattr(finding.severity, "value")
                else finding.severity, finding.title))
        for finding in diff["fixed"][:10]:
            output.info("  [已修] %s  %s" % (
                finding.severity.value if hasattr(finding.severity, "value")
                else finding.severity, finding.title))
        if len(diff["new"]) > 10 or len(diff["fixed"]) > 10:
            output.info("  （仅显示前 10 条）")

    def _report_meta(self, metrics, scoring=None) -> dict:
        """Scan identity block for the versioned JSON report envelope.

        Everything here is measured, not assumed: a reader can reconcile the
        request count against the target's own access log, and recompute the
        risk score from the per-finding breakdown.
        """
        scan = {
            "target": str(self.url),
            "risk_level": int(settings.risk),
            "finished_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        }
        scan.update(metrics.snapshot())
        if scoring is not None:
            scan["risk_score"] = scoring["score"]
            scan["scoring"] = scoring
        try:
            scan["skipped_checks"] = Services.get("capabilities").skipped()
        except NameError:
            scan["skipped_checks"] = []
        return {
            "tool": {"name": "Sitadel", "version": __version__},
            "scan": scan,
        }

    def _report_skips(self) -> None:
        """Surface checks that could not run, so "no findings" is not misread."""
        try:
            capabilities = Services.get("capabilities")
        except NameError:
            return
        summary = capabilities.summary()
        if summary:
            Services.get("output").error(summary)

    def _print_metrics(self, metrics) -> None:
        """Print a one-line metrics summary (also captured in sitadel.log)."""
        snap = metrics.snapshot()
        req = snap["requests"]
        latency = snap["latency_ms"]
        Services.get("output").info(
            "Metrics: requests=%d (ok=%d failed=%d timeout=%d out-of-scope=%d) "
            "avg=%.1fms p95=%.1fms wall=%.0fms phases=%s"
            % (
                req["total"], req["ok"], req["failed"], req["timeout"],
                req["out_of_scope"], latency["avg"], latency["p95"],
                snap["wall_ms"],
                ", ".join("%s=%.0fms" % (k, v) for k, v in snap["phases_ms"].items())
                or "-",
            )
        )


def main():
    """Console entry point (see ``[project.scripts]`` in pyproject.toml)."""
    try:
        Sitadel().main()
    except KeyboardInterrupt:
        sys.exit(output.Output().error("Interruption by the user, Quitting..."))


if __name__ == "__main__":
    main()
