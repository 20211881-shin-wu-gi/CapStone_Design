namespace MSIRiskAnalyzer;

// 기존 분석 결과를 통합 위험 판정용 증거로 변환
public static class IntegratedRiskEvidenceEvaluator
{
    public const int MaxDynamicEvidence = 512;

    public static IntegratedRiskActionResult Evaluate(
        AnalysisResult action,
        string? productCode = null,
        DynamicEvidenceAnalysisResult? dynamicEvidence = null)
    {
        ArgumentNullException.ThrowIfNull(action);

        var result = new IntegratedRiskActionResult
        {
            MsiPath = action.FilePath,
            ProductCode = productCode ?? "",
            ActionName = action.ActionName,
            ActionType = action.ActionType,

            LegacyRisk = action.Risk,
            LegacyAclBasedRisk = action.AclBasedRisk,
            LegacyAcl = action.Acl,
            LegacyVerification = action.Verification,
            LegacyAnalysisStatus = action.AnalysisStatus,

            IsExecutionModeValid = action.IsExecutionModeValid,
            IsElevatedCandidate = action.IsElevatedCandidate
        };

        // 기존 검사를 통과한 경로만 실제 접근 관측의 비교 대상으로 사용
        var target = action.LegacyValidatedFilePath;

        bool analyzed =

            action.AnalysisStatus == ActionAnalysisStatus.Analyzed ||

            (action.AnalysisStatus == ActionAnalysisStatus.NotApplicable &&

             action.IsExecutionModeValid &&

             !action.IsElevatedCandidate);
        bool notApplicableAction =
            action.AnalysisStatus == ActionAnalysisStatus.NotApplicable &&
            action.IsExecutionModeValid &&
            !action.IsElevatedCandidate;

        bool targetAvailable =
            analyzed &&
            !notApplicableAction &&
            action.PathAnalysisSupported &&
            IntegratedRiskIdentityMatcher.TryNormalizePath(
                target,
                out _);

        // 정적 분석 수행 여부
        Add(
            result,
            IntegratedRiskEvidenceKind.StaticAnalysisAvailable,
            IntegratedRiskEvidenceSource.MsiStaticAnalysis,
            analyzed
                ? IntegratedRiskEvidenceStatus.Satisfied
                : IntegratedRiskEvidenceStatus.InsufficientEvidence,
            "기존 CustomAction 분석 상태를 확인했습니다.",
            required: true);

        // 실행 모드의 유효성
        Add(
            result,
            IntegratedRiskEvidenceKind.ExecutionModeValid,
            IntegratedRiskEvidenceSource.CustomActionAnalysis,
            analyzed
                ? FromBoolean(action.IsExecutionModeValid)
                : IntegratedRiskEvidenceStatus.InsufficientEvidence,
            "기존 실행 모드 분류 결과입니다.",
            required: true);

        // 고권한 실행 후보 여부
        Add(
            result,
            IntegratedRiskEvidenceKind.ElevatedExecutionCandidate,
            IntegratedRiskEvidenceSource.CustomActionAnalysis,
            analyzed && action.IsExecutionModeValid
                ? FromBoolean(action.IsElevatedCandidate)
                : IntegratedRiskEvidenceStatus.InsufficientEvidence,
            "실제 SYSTEM 실행이 아닌 정적 실행 후보입니다.",
            required: true);

        // 실행 조건은 현재 모델만으로 실제 충족 여부를 확정할 수 없음
        Add(
            result,
            IntegratedRiskEvidenceKind.ExecutionConditionApplicable,
            IntegratedRiskEvidenceSource.CustomActionAnalysis,
            IntegratedRiskEvidenceStatus.InsufficientEvidence,
            "실제 설치 세션에서 실행 조건의 충족 여부는 확인되지 않았습니다.");

        // 실행 대상 경로
        Add(
            result,
            IntegratedRiskEvidenceKind.TargetPathResolved,
            IntegratedRiskEvidenceSource.CustomActionAnalysis,
            action.BinaryReference?.Status ==
                MsiBinaryReferenceStatus.ReferenceFound
                ? IntegratedRiskEvidenceStatus.NotApplicable
                : targetAvailable
                    ? IntegratedRiskEvidenceStatus.Satisfied
                    : IntegratedRiskEvidenceStatus.InsufficientEvidence,
            "기존 경로 검사를 통과한 대상의 존재 여부를 평가했습니다.",
            targetPath: target,
            required: action.BinaryReference?.Status != MsiBinaryReferenceStatus.ReferenceFound);


        if (notApplicableAction)
        {
            // 고권한 실행 후보가 아닌 Action에는 파일 ACL 분석을 적용하지 않음
            Add(
                result,
                IntegratedRiskEvidenceKind.StaticWritableIndicator,
                IntegratedRiskEvidenceSource.AclAnalysis,
                IntegratedRiskEvidenceStatus.NotApplicable,
                "고권한 실행 후보가 아닌 Action이므로 정적 ACL 분석을 적용하지 않습니다.");

            Add(
                result,
                IntegratedRiskEvidenceKind.EffectiveWriteAccess,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                IntegratedRiskEvidenceStatus.NotApplicable,
                "파일 실행 대상이 없어 유효 쓰기 권한 분석을 적용하지 않습니다.");

            Add(
                result,
                IntegratedRiskEvidenceKind.SupplementalResourceAcl,
                IntegratedRiskEvidenceSource.AclAnalysis,
                IntegratedRiskEvidenceStatus.NotApplicable,
                "추가 ACL 분석 대상이 아닙니다.");
        }
        else
        {
            EvaluateLegacyAcl(result, action, targetAvailable, target);

            EvaluateEffectiveAccess(result, action, targetAvailable, target);

            // 기존 상세 ACL 및 사용자 토큰 분석 결과 재사용
            IntegratedRiskDetailedAclEvaluator.Evaluate(action, result);
        }

        // Stage17_6_8_D_BinaryEvidence
        // MSI Binary 참조 및 내부 콘텐츠 분석 결과를 독립 증거로 등록
        var binary = action.BinaryReference;

        if (binary == null)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.MsiBinaryReference,
                IntegratedRiskEvidenceSource.MsiStaticAnalysis,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "CustomAction Binary 참조 분석 결과가 전달되지 않았습니다.");

            Add(
                result,
                IntegratedRiskEvidenceKind.MsiBinaryContent,
                IntegratedRiskEvidenceSource.MsiStaticAnalysis,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "Binary 콘텐츠 분석 결과가 전달되지 않았습니다.");
        }
        else
        {
            bool binaryIdentityMatched =
                string.Equals(
                    binary.ActionName,
                    action.ActionName,
                    StringComparison.Ordinal) &&
                binary.BaseType == (action.ActionType & 0x3F);

            IntegratedRiskEvidenceStatus referenceStatus =
                binary.Status == MsiBinaryReferenceStatus.NotApplicable
                    ? IntegratedRiskEvidenceStatus.NotApplicable
                    : binary.Status == MsiBinaryReferenceStatus.ReferenceFound &&
                      binaryIdentityMatched
                        ? IntegratedRiskEvidenceStatus.Satisfied
                        : binary.Status == MsiBinaryReferenceStatus.ReferenceFound
                            ? IntegratedRiskEvidenceStatus.Invalid
                            : IntegratedRiskEvidenceStatus.InsufficientEvidence;

            Add(
                result,
                IntegratedRiskEvidenceKind.MsiBinaryReference,
                IntegratedRiskEvidenceSource.MsiStaticAnalysis,
                referenceStatus,
                $"Binary 참조 상태: {binary.Status}, " +
                $"Action 식별 일치: {binaryIdentityMatched}");

            IntegratedRiskEvidenceStatus contentStatus =
                binary.Status == MsiBinaryReferenceStatus.NotApplicable
                    ? IntegratedRiskEvidenceStatus.NotApplicable
                    : referenceStatus == IntegratedRiskEvidenceStatus.Satisfied &&
                      binary.ContentAnalyzed &&
                      binary.ContentStatus is
                          MsiBinaryContentStatus.PeDll or
                          MsiBinaryContentStatus.PeExecutable
                        ? IntegratedRiskEvidenceStatus.Satisfied
                        : IntegratedRiskEvidenceStatus.InsufficientEvidence;

            Add(
                result,
                IntegratedRiskEvidenceKind.MsiBinaryContent,
                IntegratedRiskEvidenceSource.MsiStaticAnalysis,
                contentStatus,
                $"Binary 콘텐츠 상태: {binary.ContentStatus}, " +
                $"PE 분석: {binary.ContentAnalyzed}, " +
                $"DLL 여부: {binary.IsDllImage}, " +
                $"SHA256 수집: {!string.IsNullOrWhiteSpace(binary.ContentSha256)}");

        }
        EvaluateDynamicEvidence(result, dynamicEvidence, target);
        // 정적 분석 완료와 증거 충족 여부를 별도로 기록
        result.StaticAnalysisCompleted =
            action.AnalysisStatus == ActionAnalysisStatus.Analyzed &&
            result.Evidence.Any(x =>
                x.Kind == IntegratedRiskEvidenceKind.StaticAnalysisAvailable &&
                x.Status == IntegratedRiskEvidenceStatus.Satisfied);

        // 이 단계에서는 최종 위험 판정 규칙을 적용하지 않음
        result.Risk = IntegratedRiskStatus.NotAnalyzed;
        result.EvidenceLevel = IntegratedRiskEvidenceLevel.NotEvaluated;
        result.ExecutionStatus = IntegratedRiskExecutionStatus.NotEvaluated;

        result.AnalysisStatus =
            result.InvalidEvidenceCount > 0 ||
            result.InsufficientEvidenceCount > 0 ||
            result.AccessRestrictedEvidenceCount > 0 ||
            result.ConflictingEvidenceCount > 0
                ? IntegratedRiskAnalysisStatus.Partial
                : IntegratedRiskAnalysisStatus.Completed;

        result.Reason =
            "증거 평가를 수행했습니다. 최종 위험 판정은 아직 적용하지 않았습니다.";

        result.Limitations.Add(
            "경로 문자열 일치는 실제 파일 객체 동일성을 보장하지 않습니다.");

        result.Limitations.Add(
            "ProductCode 일치는 동일한 MSI 콘텐츠를 보장하지 않습니다.");

        result.Limitations.Add(
            "현재 접근 관측과 과거 실행 기록의 시간적 동일성은 확인되지 않았습니다.");

        result.Limitations.Add(
            "관리자 승인 실행과 비인가 권한상승을 구분합니다.");

        return result;
    }

    private static void EvaluateLegacyAcl(
        IntegratedRiskActionResult result,
        AnalysisResult action,
        bool targetAvailable,
        string target)
    {
        var status = IntegratedRiskEvidenceStatus.InsufficientEvidence;

        if (targetAvailable &&
            action.Acl == AclStatus.Detected)
        {
            status = IntegratedRiskEvidenceStatus.Satisfied;
        }

        // NotConfirmed는 쓰기 불가능을 확정한 결과가 아님
        Add(
            result,
            IntegratedRiskEvidenceKind.StaticWritableIndicator,
            IntegratedRiskEvidenceSource.AclAnalysis,
            status,
            "기존 정적 ACL 쓰기 가능 지표입니다. 실제 접근 권한과 구분합니다.",
            targetPath: target);


    }

    private static void EvaluateEffectiveAccess(
        IntegratedRiskActionResult result,
        AnalysisResult action,
        bool targetAvailable,
        string target)
    {
        var access = action.EffectiveAccess;

        if (access == null)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.StandardUserContext,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "현재 사용자 접근 검사 결과가 없습니다.");

            Add(
                result,
                IntegratedRiskEvidenceKind.EffectiveWriteAccess,
                IntegratedRiskEvidenceSource.EffectiveAccess,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "쓰기 접근 관측값이 없습니다.",
                targetPath: target);

            return;
        }

        bool contextCandidate =
            !access.IsAdministrator &&
            !access.IsSystem &&
            !string.IsNullOrWhiteSpace(access.UserSid) &&
            access.UserSid != "S-1-5-18" &&
            access.Status == EffectiveAccessStatus.Completed;

        // 기존 모델의 비관리자 관측은 완전한 토큰 검증과 구분
        Add(
            result,
            IntegratedRiskEvidenceKind.StandardUserContext,
            IntegratedRiskEvidenceSource.EffectiveAccess,
            access.IsAdministrator || access.IsSystem
                ? IntegratedRiskEvidenceStatus.NotSatisfied
                : IntegratedRiskEvidenceStatus.InsufficientEvidence,
            contextCandidate
                ? "비관리자 접근 검사 후보이며 상세 토큰 확인이 필요합니다."
                : "일반 사용자 실행 환경이 충분히 확인되지 않았습니다.");

        var pathStatus = targetAvailable
            ? IntegratedRiskIdentityMatcher.ComparePath(
                target,
                access.TargetPath)
            : IntegratedRiskEvidenceStatus.InsufficientEvidence;

        Add(
            result,
            IntegratedRiskEvidenceKind.TargetIdentityLinked,
            IntegratedRiskEvidenceSource.EffectiveAccess,
            pathStatus,
            "기존 검사 대상과 유효 접근 검사 경로의 문자열 비교입니다.",
            targetPath: access.TargetPath,
            targetLinked:
                pathStatus == IntegratedRiskEvidenceStatus.Satisfied);

        var writeStatus =
            IntegratedRiskEvidenceStatus.InsufficientEvidence;

        if (pathStatus == IntegratedRiskEvidenceStatus.Conflicting ||
            pathStatus == IntegratedRiskEvidenceStatus.Invalid)
        {
            writeStatus = pathStatus;
        }
        else if (
            contextCandidate &&
            pathStatus == IntegratedRiskEvidenceStatus.Satisfied)
        {
            writeStatus = access.WriteAccess switch
            {
                FileAccessStatus.Allowed =>
                    IntegratedRiskEvidenceStatus.Satisfied,

                FileAccessStatus.Denied =>
                    IntegratedRiskEvidenceStatus.AccessRestricted,

                _ =>
                    IntegratedRiskEvidenceStatus.InsufficientEvidence
            };
        }

        Add(
            result,
            IntegratedRiskEvidenceKind.EffectiveWriteAccess,
            IntegratedRiskEvidenceSource.EffectiveAccess,
            writeStatus,
            "현재 계정의 파일 열기 관측이며 실제 파일 변경을 의미하지 않습니다.",
            targetPath: access.TargetPath,
            targetLinked:
                pathStatus == IntegratedRiskEvidenceStatus.Satisfied);
    }

    private static void EvaluateDynamicEvidence(
        IntegratedRiskActionResult result,
        DynamicEvidenceAnalysisResult? dynamicEvidence,
        string target)
    {
        if (dynamicEvidence == null)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.HistoricalExecution,
                IntegratedRiskEvidenceSource.DynamicEvidence,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "동적 실행 증거가 제공되지 않았습니다.");

            return;
        }

        if (dynamicEvidence.EvidenceLimitReached ||
            dynamicEvidence.ComparisonLimitReached ||
            dynamicEvidence.Evidence.Count > MaxDynamicEvidence)
        {
            result.Limitations.Add(
                "동적 증거 수집 또는 비교 범위에 제한이 존재합니다.");

            Add(
                result,
                IntegratedRiskEvidenceKind.HistoricalExecution,
                IntegratedRiskEvidenceSource.DynamicEvidence,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "동적 증거의 전체 범위를 확인할 수 없습니다.");

            return;
        }

        var candidates = dynamicEvidence.Evidence
            .Where(x => x != null &&
                (x.Source == DynamicEvidenceSource.Canary ||
                 x.Source == DynamicEvidenceSource.Sysmon ||
                 x.Source == DynamicEvidenceSource.MsiLog))
            .ToList();

        // 중복 증거 ID를 독립적인 복수 증거로 집계하지 않음
        var duplicateIds = candidates
            .Where(x => !string.IsNullOrWhiteSpace(x.EvidenceId))
            .GroupBy(x => x.EvidenceId, StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .Select(g => g.Key)
            .ToHashSet(StringComparer.Ordinal);

        if (candidates.Count == 0)
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.HistoricalExecution,
                IntegratedRiskEvidenceSource.DynamicEvidence,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "실행 기록 후보가 없습니다.");

            return;
        }

        foreach (var item in candidates)
        {
            if (string.IsNullOrWhiteSpace(item.EvidenceId) ||
                duplicateIds.Contains(item.EvidenceId))
            {
                Add(
                    result,
                    IntegratedRiskEvidenceKind.HistoricalExecution,
                    IntegratedRiskEvidenceSource.DynamicEvidence,
                    IntegratedRiskEvidenceStatus.Invalid,
                    "누락되거나 중복된 원본 증거 ID입니다.");

                continue;
            }

            var packageStatus =
                IntegratedRiskIdentityMatcher.ComparePackage(
                    result.MsiPath,
                    result.ProductCode,
                    item.MsiPath,
                    item.ProductCode);

            var actionStatus =
                IntegratedRiskIdentityMatcher.CompareActionName(
                    result.ActionName,
                    item.ActionName);

            var targetStatus =
                IntegratedRiskIdentityMatcher.ComparePath(
                    target,
                    item.TargetPath);

            // 다른 패키지나 Action의 기록은 현재 대상의 충돌로 합산하지 않음
            if (packageStatus == IntegratedRiskEvidenceStatus.Conflicting ||
                actionStatus == IntegratedRiskEvidenceStatus.Conflicting)
            {
                continue;
            }

            bool packageMatched =
                packageStatus == IntegratedRiskEvidenceStatus.Satisfied;

            bool actionMatched =
                actionStatus == IntegratedRiskEvidenceStatus.Satisfied;

            bool targetMatched =
                targetStatus == IntegratedRiskEvidenceStatus.Satisfied &&
                !item.IsEstimatedPath;

            var source = item.Source switch
            {
                DynamicEvidenceSource.Canary =>
                    IntegratedRiskEvidenceSource.Canary,

                DynamicEvidenceSource.Sysmon =>
                    IntegratedRiskEvidenceSource.Sysmon,

                DynamicEvidenceSource.MsiLog =>
                    IntegratedRiskEvidenceSource.MsiLog,

                _ => IntegratedRiskEvidenceSource.DynamicEvidence
            };

            var status =
                IntegratedRiskEvidenceStatus.InsufficientEvidence;

            if (item.Status == DynamicEvidenceStatus.AccessRestricted)
            {
                status = IntegratedRiskEvidenceStatus.AccessRestricted;
            }
            else if (
                item.Status == DynamicEvidenceStatus.Invalid ||
                packageStatus == IntegratedRiskEvidenceStatus.Invalid ||
                actionStatus == IntegratedRiskEvidenceStatus.Invalid ||
                targetStatus == IntegratedRiskEvidenceStatus.Invalid)
            {
                status = IntegratedRiskEvidenceStatus.Invalid;
            }
            else if (
                item.Status == DynamicEvidenceStatus.Available &&
                packageMatched &&
                actionMatched &&
                targetMatched &&
                item.IsHistoricalEvidence &&
                item.RuntimeExecutionObserved &&
                item.TimestampUtc.HasValue)
            {
                status = IntegratedRiskEvidenceStatus.Satisfied;
            }

            Add(
                result,
                IntegratedRiskEvidenceKind.HistoricalExecution,
                source,
                status,
                "과거 실행 기록과 현재 분석 대상의 식별 정보 비교입니다.",
                targetPath: item.TargetPath,
                original: item,
                packageLinked: packageMatched,
                actionLinked: actionMatched,
                targetLinked: targetMatched);

            // SYSTEM 실행 관측은 비인가 권한상승 확정과 별개
            var systemStatus =
                status == IntegratedRiskEvidenceStatus.Satisfied &&
                item.ExecutionUserSid == "S-1-5-18"
                    ? IntegratedRiskEvidenceStatus.Satisfied
                    : IntegratedRiskEvidenceStatus.InsufficientEvidence;

            Add(
                result,
                IntegratedRiskEvidenceKind.HistoricalSystemExecution,
                source,
                systemStatus,
                "과거 실행 기록의 SYSTEM SID 관측 여부입니다.",
                targetPath: item.TargetPath,
                original: item,
                packageLinked: packageMatched,
                actionLinked: actionMatched,
                targetLinked: targetMatched);
        }

        if (!result.Evidence.Any(x =>
            x.Kind == IntegratedRiskEvidenceKind.HistoricalExecution))
        {
            Add(
                result,
                IntegratedRiskEvidenceKind.HistoricalExecution,
                IntegratedRiskEvidenceSource.DynamicEvidence,
                IntegratedRiskEvidenceStatus.InsufficientEvidence,
                "현재 패키지 및 Action에 연결할 실행 기록이 없습니다.");
        }
    }

    private static IntegratedRiskEvidenceStatus FromBoolean(bool value)
    {
        return value
            ? IntegratedRiskEvidenceStatus.Satisfied
            : IntegratedRiskEvidenceStatus.NotSatisfied;
    }

    private static void Add(
        IntegratedRiskActionResult result,
        IntegratedRiskEvidenceKind kind,
        IntegratedRiskEvidenceSource source,
        IntegratedRiskEvidenceStatus status,
        string reason,
        string? targetPath = null,
        bool required = false,
        DynamicEvidenceInfo? original = null,
        bool packageLinked = false,
        bool actionLinked = false,
        bool targetLinked = false)
    {
        var evidence = new IntegratedRiskEvidence
        {
            Kind = kind,
            Source = source,
            Status = status,
            Reason = reason,

            MsiPath = original?.MsiPath ?? result.MsiPath,
            ProductCode = original?.ProductCode ?? result.ProductCode,
            ActionName = original?.ActionName ?? result.ActionName,
            TargetPath = targetPath ?? "",

            SourceEvidenceId = original?.EvidenceId ?? "",
            ObservedAtUtc = original?.TimestampUtc,

            IsHistoricalEvidence =
                original?.IsHistoricalEvidence ?? false,

            IsEstimatedPath =
                original?.IsEstimatedPath ?? false,

            IsRequired = required,

            PackageIdentityLinked = packageLinked,
            ActionIdentityLinked = actionLinked,
            TargetIdentityLinked = targetLinked
        };

        // 원본 명령줄이나 민감 문자열은 복사하지 않음
        result.Evidence.Add(evidence);
    }
}
