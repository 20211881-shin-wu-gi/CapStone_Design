using System.Text;

namespace MSIRiskAnalyzer;

// 설치 및 복구 비교 결과를 읽기 쉬운 보고서로 변환
public static class MsiExecutionComparisonFormatter
{
    public static string FormatSummary(
        MsiExecutionExtendedResult result)
    {
        var comparison = result.Comparison;
        var output = new StringBuilder();

        output.AppendLine("INSTALL / REPAIR COMPARISON");
        output.AppendLine($"Analysis ID: {comparison.AnalysisId}");
        output.AppendLine($"Log Comparison Status: {comparison.Status}");
        output.AppendLine($"Log Comparison Reason: {Safe(comparison.Reason)}");
        output.AppendLine($"Package Identity Status: {result.IdentityStatus}");
        output.AppendLine($"Package Identity Reason: {Safe(result.IdentityReason)}");

        // 로그 비교 결과와 제품 식별 충돌을 구분
        if (result.IdentityStatus ==
                MsiExecutionIdentityStatus.ProductCodeConflict ||
            result.IdentityStatus ==
                MsiExecutionIdentityStatus.PackageContentChanged)
        {
            output.AppendLine(
                "Combined Interpretation: PACKAGE CONFLICT - DO NOT ATTRIBUTE LOG COMPARISON TO SELECTED MSI");
        }
        else if (!result.CurrentPackageProductCodesMatched)
        {
            output.AppendLine(
                "Combined Interpretation: PACKAGE RELATION NOT ESTABLISHED");
        }
        else
        {
            output.AppendLine(
                "Combined Interpretation: PRODUCT CODE INDICATORS MATCHED");
        }

        output.AppendLine($"Package Hashes Matched: {comparison.PackageHashesMatched}");
        output.AppendLine($"Log ProductCodes Matched: {comparison.LogProductCodesMatched}");
        output.AppendLine($"Current Package ProductCodes Matched: {result.CurrentPackageProductCodesMatched}");

        output.AppendLine($"Log Comparison Count: {comparison.ComparisonCount}");
        output.AppendLine($"Log Match Count: {comparison.MatchCount}");
        output.AppendLine($"Log Difference Count: {comparison.DifferenceCount}");
        output.AppendLine($"Log Unavailable Count: {comparison.UnavailableCount}");

        output.AppendLine($"Sysmon Comparison Count: {result.SysmonComparisonCount}");
        output.AppendLine($"Sysmon Match Count: {result.SysmonMatchCount}");
        output.AppendLine($"Sysmon Difference Count: {result.SysmonDifferenceCount}");
        output.AppendLine($"Sysmon Unavailable Count: {result.SysmonUnavailableCount}");

        return output.ToString();
    }

    public static string Format(
        MsiExecutionExtendedResult result)
    {
        var comparison = result.Comparison;
        var output = new StringBuilder();

        output.AppendLine("========== PACKAGE EVIDENCE ==========");
        output.AppendLine($"MSI Path: {Safe(comparison.MsiPath)}");
        output.AppendLine($"Started UTC: {comparison.StartedUtc:O}");
        output.AppendLine($"Completed UTC: {comparison.CompletedUtc:O}");
        output.AppendLine($"Current ProductCode: {result.CurrentPackageProductCode}");
        output.AppendLine($"Identity Status: {result.IdentityStatus}");
        output.AppendLine($"Identity Reason: {Safe(result.IdentityReason)}");

        AppendHash(
            output,
            "Initial Package Hash",
            comparison.InitialPackageHash);

        AppendHash(
            output,
            "Final Package Hash",
            comparison.FinalPackageHash);

        AppendHash(
            output,
            "Identity Initial Hash",
            result.IdentityInitialHash);

        AppendHash(
            output,
            "Identity Final Hash",
            result.IdentityFinalHash);

        output.AppendLine($"Package Content Changed: {comparison.PackageContentChanged}");

        AppendLog(
            output,
            "INSTALL LOG",
            comparison.InstallLog);

        AppendLog(
            output,
            "REPAIR LOG",
            comparison.RepairLog);

        output.AppendLine();
        output.AppendLine("========== LOG EVIDENCE COMPARISON ==========");

        var evidence = comparison.EvidenceComparison;

        if (evidence is null)
        {
            output.AppendLine("Status: NotCompared");
        }
        else
        {
            output.AppendLine($"Status: {evidence.Status}");
            output.AppendLine($"Reason: {Safe(evidence.Reason)}");
            output.AppendLine($"Comparison Count: {evidence.ComparisonCount}");
            output.AppendLine($"Match Count: {evidence.MatchCount}");
            output.AppendLine($"Difference Count: {evidence.DifferenceCount}");
            output.AppendLine($"Unavailable Count: {evidence.UnavailableCount}");

            foreach (var action in evidence.ActionComparisons)
            {
                output.AppendLine();
                output.AppendLine($"Category: {Safe(action.Category)}");

                output.AppendLine(
                    "Common Observations: " +
                    JoinSafe(action.CommonObservations));

                output.AppendLine(
                    "Install Only Observations: " +
                    JoinSafe(action.InstallOnlyObservations));

                output.AppendLine(
                    "Repair Only Observations: " +
                    JoinSafe(action.RepairOnlyObservations));
            }
        }

        AppendSysmon(
            output,
            "INSTALL SYSMON OBSERVATIONS",
            result.InstallSysmon);

        AppendSysmon(
            output,
            "REPAIR SYSMON OBSERVATIONS",
            result.RepairSysmon);

        output.AppendLine();
        output.AppendLine("========== SYSMON COMPARISON ==========");
        output.AppendLine($"Observation Windows Valid: {result.ObservationWindowsValid}");

        foreach (var check in result.SysmonChecks)
        {
            output.AppendLine();
            output.AppendLine($"Name: {Safe(check.Name)}");
            output.AppendLine($"Install: {Safe(check.InstallValue)}");
            output.AppendLine($"Repair: {Safe(check.RepairValue)}");
            output.AppendLine($"Status: {check.Status}");
            output.AppendLine($"Reason: {Safe(check.Reason)}");
        }

        output.AppendLine();
        output.AppendLine("========== WARNINGS ==========");

        foreach (string warning in comparison.Warnings
                     .Concat(result.Warnings)
                     .Distinct())
        {
            output.AppendLine("- " + Safe(warning));
        }

        output.AppendLine();
        output.AppendLine("========== VERIFICATION BOUNDARIES ==========");
        output.AppendLine($"Package Identity Verified: {comparison.PackageIdentityVerified}");
        output.AppendLine($"Historical Package Identity Verified: {result.HistoricalPackageIdentityVerified}");
        output.AppendLine($"Execution Sessions Verified: {result.ExecutionSessionsVerified}");
        output.AppendLine($"Actual Execution Difference Verified: {comparison.ActualExecutionDifferenceVerified}");
        output.AppendLine($"Evidence Integrity Verified: {result.EvidenceIntegrityVerified}");
        output.AppendLine($"Evidence Authenticity Verified: {result.EvidenceAuthenticityVerified}");
        output.AppendLine($"Unauthorized Privilege Escalation Verified: {result.UnauthorizedPrivilegeEscalationVerified}");
        output.AppendLine($"Risk Verdict Changed: {result.RiskVerdictChanged}");
        output.AppendLine($"File Content Modified: {result.FileContentModified}");

        return output.ToString();
    }

    // 로그의 관측값을 출력하며 실제 실행 여부와 구분
    private static void AppendLog(
        StringBuilder output,
        string title,
        MsiExecutionLogResult? log)
    {
        output.AppendLine();
        output.AppendLine($"========== {title} ==========");

        if (log is null)
        {
            output.AppendLine("Status: NotCollected");
            return;
        }

        var session = log.Session;

        output.AppendLine($"Log Status: {session.MsiLogStatus}");
        output.AppendLine($"ProductCode: {session.ProductCode}");
        output.AppendLine($"Observed Operation: {session.ObservedOperation}");
        output.AppendLine($"Outcome: {session.Outcome}");
        output.AppendLine($"Exit Code: {session.ExitCode}");
        output.AppendLine($"Log SHA-256: {Safe(session.MsiLogSha256)}");
        output.AppendLine($"Log Content Consistency Observed: {log.LogContentConsistencyObserved}");
        output.AppendLine($"Elevation Requirement Observed: {log.ElevationRequirementObserved}");
        output.AppendLine($"Credential Prompt Observed: {log.CredentialPromptObserved}");

        output.AppendLine(
            "CustomAction Observations: " +
            JoinSafe(log.CustomActionNames));
    }

    private static void AppendHash(
        StringBuilder output,
        string name,
        EvidenceFileHashResult? hash)
    {
        output.AppendLine($"{name}:");

        if (hash is null)
        {
            output.AppendLine("  Status: NotCollected");
            return;
        }

        output.AppendLine($"  Status: {hash.Status}");
        output.AppendLine($"  SHA-256: {Safe(hash.Sha256)}");
        output.AppendLine($"  File Size: {hash.FileSize}");
        output.AppendLine($"  Metadata Consistent: {hash.MetadataConsistent}");
    }

    // Sysmon 수집 범위와 관측 개수를 함께 표시
    private static void AppendSysmon(
        StringBuilder output,
        string title,
        MsiExecutionSysmonObservation observation)
    {
        output.AppendLine();
        output.AppendLine($"========== {title} ==========");

        output.AppendLine($"Collection Status: {observation.CollectionStatus}");
        output.AppendLine($"Reason: {Safe(observation.Reason)}");
        output.AppendLine($"Window Start UTC: {observation.Window?.StartUtc:O}");
        output.AppendLine($"Window End UTC: {observation.Window?.EndUtc:O}");
        output.AppendLine($"Collected Event Count: {observation.CollectedEventCount}");
        output.AppendLine($"Collection Limit Reached: {observation.CollectionLimitReached}");
        output.AppendLine($"Query Exhausted: {observation.QueryExhausted}");
        output.AppendLine($"Collection Complete: {observation.CollectionComplete}");

        output.AppendLine($"MSI Process Count: {observation.MsiProcessCount}");
        output.AppendLine($"MSI Descendant Count: {observation.MsiDescendantCount}");
        output.AppendLine($"MSI Related Process Count: {observation.MsiRelatedProcessCount}");

        output.AppendLine($"SYSTEM MSI Process Count: {observation.SystemMsiProcessCount}");
        output.AppendLine($"SYSTEM MSI Descendant Count: {observation.SystemMsiDescendantCount}");
        output.AppendLine($"SYSTEM MSI Related Process Count: {observation.SystemMsiRelatedProcessCount}");

        output.AppendLine($"Linked Parent Count: {observation.LinkedParentCount}");
        output.AppendLine($"SYSTEM Execution Observed: {observation.SystemExecutionObserved}");

        output.AppendLine(
            "Observed Accounts: " +
            JoinSafe(observation.ObservedAccounts));

        output.AppendLine($"Execution Session Verified: {observation.ExecutionSessionVerified}");
        output.AppendLine($"Package Execution Linked: {observation.PackageExecutionLinked}");
        AppendBinaryRuntimeEvidence(output, observation);
    }

    // Binary DLL 런타임 분석 결과 출력
    private static void AppendBinaryRuntimeEvidence(
        StringBuilder output,
        MsiExecutionSysmonObservation observation)
    {
        output.AppendLine();
        output.AppendLine("[BINARY RUNTIME EVIDENCE]");

        output.AppendLine(
            $"Analyzed Binary Count: {observation.BinaryRuntimeEvidence.Count}");

        if (observation.BinaryRuntimeEvidence.Count == 0)
        {
            output.AppendLine("Runtime Evidence: Not Available");
            return;
        }

        foreach (var item in observation.BinaryRuntimeEvidence)
        {
            output.AppendLine();
            output.AppendLine($"Action: {Safe(item.ActionName)}");
            output.AppendLine($"Binary: {Safe(item.BinaryName)}");
            output.AppendLine($"Status: {Safe(item.Status)}");
            output.AppendLine($"Verified: {item.Verified}");
            output.AppendLine($"Expected SHA256: {Safe(item.ExpectedSha256)}");
            output.AppendLine($"Candidate Processes: {item.CandidateProcessCount}");
            output.AppendLine($"Runtime Load Count: {item.RuntimeLoadCount}");
            output.AppendLine($"Reason: {Safe(item.Reason)}");

            output.AppendLine("Evidence:");

            foreach (var evidence in item.Evidence)
            {
                output.AppendLine($"- {Safe(evidence)}");
            }

            output.AppendLine("Runtime Matches:");

            foreach (var match in item.Matches)
            {
                output.AppendLine(
                    $"  Process GUID: {Safe(match.ProcessGuid)}");

                output.AppendLine(
                    $"  Process Image: {Safe(match.ProcessImage)}");

                output.AppendLine(
                    $"  Loaded DLL: {Safe(match.LoadedDllPath)}");

                output.AppendLine(
                    $"  Runtime SHA256: {Safe(match.RuntimeSha256)}");

                output.AppendLine(
                    $"  Expected SHA256: {Safe(match.ExpectedSha256)}");

                output.AppendLine(
                    $"  Event Record ID: {match.EventRecordId}");

                output.AppendLine(
                    $"  Timestamp UTC: {match.TimestampUtc:O}");
            }
        }

        output.AppendLine();
        output.AppendLine(
            "Runtime evidence does not independently establish privilege escalation.");
    }

    public static string FormatLimitations(
        MsiExecutionExtendedResult result)
    {
        var limitations = result.Comparison.Limitations
            .Concat(result.Limitations)
            .Concat(result.InstallSysmon.Limitations)
            .Concat(result.RepairSysmon.Limitations)
            .Distinct()
            .Select(x => "- " + Safe(x));

        return string.Join(
            Environment.NewLine,
            limitations);
    }

    private static string JoinSafe(
        IEnumerable<string> values)
    {
        return string.Join(
            ", ",
            values.Select(Safe));
    }

    // 외부 입력의 제어문자가 보고서 구조를 변경하지 않도록 처리
    private static string Safe(string? value)
    {
        return string.Concat(
            (value ?? "").Select(c =>
                char.IsControl(c)
                    ? $"\\u{(int)c:X4}"
                    : c.ToString()));
    }
}
