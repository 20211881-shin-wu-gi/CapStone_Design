using System;
using System.Collections.Generic;
using System.Linq;
using System.Globalization;

namespace MSIRiskAnalyzer;

// CustomAction 및 기존 위험 분석 관측값 비교
public static class MsiPackageActionComparer
{
    public static void Append(
        MsiPackageComparisonResult result,
        MsiPackageAnalysisResult left,
        MsiPackageAnalysisResult right,
        int maxItems)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);

        if (maxItems < 1 ||
            maxItems >
                MsiMultiAnalysisOptions.AbsoluteMaxComparisonItemsPerPair)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxItems));
        }

        var writer = new ActionWriter(
            result,
            maxItems);

        // 변경된 패키지 또는 불완전한 해시 증거는 비교하지 않음
        if (!left.PackageHashesMatched ||
            !right.PackageHashesMatched ||
            left.PackageContentChanged ||
            right.PackageContentChanged ||
            !left.DatabaseOpened ||
            !right.DatabaseOpened)
        {
            writer.Unavailable(
                MsiPackageComparisonCategory.CustomAction,
                "CustomAction",
                "PackageEvidence",
                "안정적인 패키지 관측 증거가 부족합니다.");

            return;
        }

        // 테이블 조회 실패를 레코드 미존재로 해석하지 않음
        if (!left.CustomActions.CollectionComplete ||
            !right.CustomActions.CollectionComplete)
        {
            writer.Unavailable(
                MsiPackageComparisonCategory.CustomAction,
                "CustomAction",
                "TableComparison",
                "CustomAction 테이블 수집이 완료되지 않았습니다.");

            return;
        }

        if ((left.CustomActions.Status ==
                MsiPackageCollectionStatus.TableAbsent &&
             left.CustomActions.RecordCount > 0) ||
            (right.CustomActions.Status ==
                MsiPackageCollectionStatus.TableAbsent &&
             right.CustomActions.RecordCount > 0))
        {
            writer.Add(
                MsiPackageComparisonCategory.CustomAction,
                "CustomAction",
                "TableConsistency",
                left.CustomActions.Status,
                right.CustomActions.Status,
                MsiPackageComparisonItemStatus.Ambiguous,
                "테이블 상태와 레코드가 충돌합니다.");

            return;
        }

        writer.Compare(
            MsiPackageComparisonCategory.CustomAction,
            "CustomAction",
            "TablePresence",
            left.CustomActions.Status,
            right.CustomActions.Status);

        writer.Compare(
            MsiPackageComparisonCategory.CustomAction,
            "CustomAction",
            "RecordCount",
            left.CustomActionCount,
            right.CustomActionCount);

        var leftGroups = left.CustomActions.Records
            .GroupBy(
                x => x.Action ?? "",
                StringComparer.Ordinal)
            .ToDictionary(
                x => x.Key,
                x => x.ToList(),
                StringComparer.Ordinal);

        var rightGroups = right.CustomActions.Records
            .GroupBy(
                x => x.Action ?? "",
                StringComparer.Ordinal)
            .ToDictionary(
                x => x.Key,
                x => x.ToList(),
                StringComparer.Ordinal);

        // 위험 분석 결과도 Action 키 기준으로 연결
        var leftRisk = BuildActionIndex(left);
        var rightRisk = BuildActionIndex(right);

        var keys = leftGroups.Keys
            .Union(
                rightGroups.Keys,
                StringComparer.Ordinal)
            .OrderBy(
                x => x,
                StringComparer.Ordinal);

        foreach (string key in keys)
        {
            if (writer.LimitReached)
                break;

            leftGroups.TryGetValue(
                key,
                out var leftActions);

            rightGroups.TryGetValue(
                key,
                out var rightActions);

            int leftCount = leftActions?.Count ?? 0;
            int rightCount = rightActions?.Count ?? 0;

            if (string.IsNullOrWhiteSpace(key) ||
                leftCount > 1 ||
                rightCount > 1)
            {
                writer.Add(
                    MsiPackageComparisonCategory.CustomAction,
                    key,
                    "RecordIdentity",
                    leftCount,
                    rightCount,
                    MsiPackageComparisonItemStatus.Ambiguous,
                    "Action 키가 비어 있거나 중복되었습니다.");

                continue;
            }

            if (leftCount == 0 || rightCount == 0)
            {
                writer.Add(
                    MsiPackageComparisonCategory.CustomAction,
                    key,
                    "RecordPresence",
                    leftCount > 0 ? "Present" : "Absent",
                    rightCount > 0 ? "Present" : "Absent",
                    leftCount > 0
                        ? MsiPackageComparisonItemStatus.LeftOnly
                        : MsiPackageComparisonItemStatus.RightOnly,
                    "동일 Action 키가 한쪽에만 존재합니다.");

                continue;
            }

            CustomActionInfo a = leftActions![0];
            CustomActionInfo b = rightActions![0];

            CompareRaw(
                writer,
                key,
                a,
                b);

            CompareExecutionAttributes(
                writer,
                key,
                a,
                b);

            leftRisk.TryGetValue(
                key,
                out var leftResults);

            rightRisk.TryGetValue(
                key,
                out var rightResults);

            CompareRisk(
                writer,
                result,
                key,
                a,
                b,
                leftResults,
                rightResults);
        }

        // 집계 비교는 모든 Action 위험 분석이 확보된 경우에만 수행
        CompareAggregates(
            writer,
            result,
            left,
            right);
    }

    // 기존 Action 분석 결과의 인덱스 생성
    private static Dictionary<string, List<MsiPackageActionResult>>
        BuildActionIndex(MsiPackageAnalysisResult package)
    {
        return package.ActionResults
            .Where(x => x.Action is not null)
            .GroupBy(
                x => x.Action!.Action ?? "",
                StringComparer.Ordinal)
            .ToDictionary(
                x => x.Key,
                x => x.ToList(),
                StringComparer.Ordinal);
    }

    // CustomAction 원본 속성 비교
    private static void CompareRaw(
        ActionWriter writer,
        string key,
        CustomActionInfo left,
        CustomActionInfo right)
    {
        var category =
            MsiPackageComparisonCategory.CustomAction;

        writer.Compare(
            category,
            key,
            "Type",
            left.Type,
            right.Type);

        // 민감 문자열은 비교하되 원본 값을 저장하지 않음
        writer.CompareRedacted(
            category,
            key,
            "Source",
            left.Source,
            right.Source);

        writer.CompareRedacted(
            category,
            key,
            "Target",
            left.Target,
            right.Target);

        writer.CompareRedacted(
            category,
            key,
            "Condition",
            left.Condition,
            right.Condition);

        CompareSequences(
            writer,
            key,
            left,
            right);
    }

    // 실행 시퀀스 및 조건 비교
    private static void CompareSequences(
        ActionWriter writer,
        string key,
        CustomActionInfo left,
        CustomActionInfo right)
    {
        var category =
            MsiPackageComparisonCategory.CustomAction;

        if (left.SequenceEntries is null ||
            right.SequenceEntries is null)
        {
            writer.Unavailable(
                category,
                key,
                "SequenceEntries",
                "실행 시퀀스 정보가 부족합니다.");

            return;
        }

        var a = left.SequenceEntries
            .Select(x => (
                x.TableName,
                x.Sequence,
                x.Condition))
            .OrderBy(x => x.TableName, StringComparer.Ordinal)
            .ThenBy(x => x.Sequence)
            .ThenBy(x => x.Condition, StringComparer.Ordinal)
            .ToArray();

        var b = right.SequenceEntries
            .Select(x => (
                x.TableName,
                x.Sequence,
                x.Condition))
            .OrderBy(x => x.TableName, StringComparer.Ordinal)
            .ThenBy(x => x.Sequence)
            .ThenBy(x => x.Condition, StringComparer.Ordinal)
            .ToArray();

        writer.Compare(
            category,
            key,
            "SequenceEntryCount",
            a.Length,
            b.Length);

        bool matched = a.SequenceEqual(b);

        writer.Add(
            category,
            key,
            "SequenceEntries",
            "(redacted)",
            "(redacted)",
            matched
                ? MsiPackageComparisonItemStatus.Match
                : MsiPackageComparisonItemStatus.DifferenceObserved,
            "수집된 실행 시퀀스와 조건을 비교했습니다.");
    }

    // 기존 분류기를 사용한 실행 유형 비교
    private static void CompareExecutionAttributes(
        ActionWriter writer,
        string key,
        CustomActionInfo left,
        CustomActionInfo right)
    {
        var category =
            MsiPackageComparisonCategory.ExecutionAttributes;

        var a = CustomActionClassifier.Classify(left);
        var b = CustomActionClassifier.Classify(right);

        writer.Compare(
            category,
            key,
            "BaseType",
            a.BaseType,
            b.BaseType);

        writer.Compare(
            category,
            key,
            "ActionKind",
            a.Kind,
            b.Kind);

        // MSI Type 비트의 원본 관측값 비교
        writer.Compare(
            category,
            key,
            "InScriptFlag",
            (left.Type & 0x400) != 0,
            (right.Type & 0x400) != 0);

        writer.Compare(
            category,
            key,
            "NoImpersonateFlag",
            (left.Type & 0x800) != 0,
            (right.Type & 0x800) != 0);

        writer.Compare(
            category,
            key,
            "ExecutionMode",
            a.ExecutionMode,
            b.ExecutionMode);
    }

    // 기존 위험 분석 결과의 비교
    private static void CompareRisk(
        ActionWriter writer,
        MsiPackageComparisonResult result,
        string key,
        CustomActionInfo leftAction,
        CustomActionInfo rightAction,
        List<MsiPackageActionResult>? left,
        List<MsiPackageActionResult>? right)
    {
        var category =
            MsiPackageComparisonCategory.RiskIndicator;

        if (left?.Count != 1 ||
            right?.Count != 1)
        {
            writer.Unavailable(
                category,
                key,
                "RiskAnalysis",
                "유일한 Action 분석 결과를 연결하지 못했습니다.");

            return;
        }

        var a = left[0];
        var b = right[0];

        // 다른 Action 분석 결과의 잘못된 연결 방지
        if (!ReferenceEquals(a.Action, leftAction) ||
            !ReferenceEquals(b.Action, rightAction))
        {
            writer.Unavailable(
                category,
                key,
                "RiskAnalysisLink",
                "원본 Action과 분석 결과의 연결을 확인하지 못했습니다.");

            return;
        }

        writer.Compare(
            MsiPackageComparisonCategory.AnalysisCoverage,
            key,
            "ActionAnalysisStatus",
            a.Status,
            b.Status);

        if (a.RiskAnalysis is null ||
            b.RiskAnalysis is null)
        {
            writer.Unavailable(
                category,
                key,
                "RiskAnalysis",
                "기존 위험 분석 결과가 부족합니다.");

            return;
        }

        var ar = a.RiskAnalysis;
        var br = b.RiskAnalysis;

        writer.Compare(
            MsiPackageComparisonCategory.AnalysisCoverage,
            key,
            "RiskAnalysisStatus",
            ar.AnalysisStatus,
            br.AnalysisStatus);

        writer.Compare(
            MsiPackageComparisonCategory.ExecutionAttributes,
            key,
            "ElevatedCandidate",
            ar.IsElevatedCandidate,
            br.IsElevatedCandidate);

        writer.Compare(
            MsiPackageComparisonCategory.ExecutionAttributes,
            key,
            "ExecutionModeValid",
            ar.IsExecutionModeValid,
            br.IsExecutionModeValid);

        // 기본 분석 환경이 다르면 ACL 관측값 비교를 제한
        if (result.AnalysisContextsMatched != true)
        {
            writer.Unavailable(
                MsiPackageComparisonCategory.Acl,
                key,
                "AclComparison",
                "기본 분석 환경 일치를 확인하지 못했습니다.");

            writer.Unavailable(
                category,
                key,
                "RiskComparison",
                "환경 의존적 위험 지표 비교를 제한합니다.");

            return;
        }

        if (ar.AnalysisStatus != ActionAnalysisStatus.Analyzed ||
            br.AnalysisStatus != ActionAnalysisStatus.Analyzed)
        {
            writer.Unavailable(
                category,
                key,
                "RiskComparison",
                "한쪽 이상의 위험 분석이 완료되지 않았습니다.");

            return;
        }

        if (ar.Risk == RiskStatus.Unknown ||
            br.Risk == RiskStatus.Unknown)
        {
            writer.Unavailable(
                category,
                key,
                "Risk",
                "위험 판정 관측값이 불충분합니다.");
        }
        else
        {
            writer.Compare(
                category,
                key,
                "Risk",
                ar.Risk,
                br.Risk);
        }

        if (ar.Acl == AclStatus.Unknown ||
            br.Acl == AclStatus.Unknown)
        {
            writer.Unavailable(
                MsiPackageComparisonCategory.Acl,
                key,
                "AclStatus",
                "ACL 관측값이 불충분합니다.");
        }
        else
        {
            writer.Compare(
                MsiPackageComparisonCategory.Acl,
                key,
                "AclStatus",
                ar.Acl,
                br.Acl);
        }

        writer.Compare(
            MsiPackageComparisonCategory.AnalysisCoverage,
            key,
            "DetailedAclEvidenceLinked",
            ar.DetailedAclEvidenceLinked,
            br.DetailedAclEvidenceLinked);
    }

    // 위험 지표 집계의 비교 가능 여부 확인
    private static bool HasCompleteRiskCoverage(
        MsiPackageAnalysisResult package)
    {
        if (!package.CustomActions.CollectionComplete)
            return false;

        if (package.CustomActionCount == 0)
            return package.ActionResults.Count == 0;

        if (package.ActionAnalysisStatus !=
            MsiPackageCollectionStatus.Available)
        {
            return false;
        }

        if (package.ActionAnalysisCount !=
            package.CustomActionCount)
        {
            return false;
        }

        var groups = BuildActionIndex(package);

        var keys = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (var action in package.CustomActions.Records)
        {
            if (string.IsNullOrWhiteSpace(action.Action) ||
                !keys.Add(action.Action) ||
                !groups.TryGetValue(action.Action, out var items) ||
                items.Count != 1)
            {
                return false;
            }

            var item = items[0];

            if (!ReferenceEquals(item.Action, action) ||
                item.Status != MsiPackageCollectionStatus.Available ||
                item.RiskAnalysis is null ||
                item.RiskAnalysis.AnalysisStatus !=
                    ActionAnalysisStatus.Analyzed ||
                item.RiskAnalysis.Risk == RiskStatus.Unknown ||
                item.RiskAnalysis.Acl == AclStatus.Unknown)
            {
                return false;
            }
        }

        return true;
    }

    // 패키지별 위험 지표 개수 비교
    private static void CompareAggregates(
        ActionWriter writer,
        MsiPackageComparisonResult result,
        MsiPackageAnalysisResult left,
        MsiPackageAnalysisResult right)
    {
        var category =
            MsiPackageComparisonCategory.RiskIndicator;

        if (result.AnalysisContextsMatched != true ||
            !HasCompleteRiskCoverage(left) ||
            !HasCompleteRiskCoverage(right))
        {
            writer.Unavailable(
                category,
                "Package",
                "RiskIndicatorCounts",
                "동일한 기본 환경과 충분한 위험 분석 범위가 필요합니다.");

            return;
        }

        writer.Compare(
            category,
            "Package",
            "ElevatedCandidateCount",
            left.ElevatedCandidateCount,
            right.ElevatedCandidateCount);

        writer.Compare(
            category,
            "Package",
            "PotentialRiskCount",
            left.PotentialRiskCount,
            right.PotentialRiskCount);

        writer.Compare(
            category,
            "Package",
            "ReviewRequiredCount",
            left.ReviewRequiredCount,
            right.ReviewRequiredCount);

        writer.Compare(
            category,
            "Package",
            "WritableIndicatorCount",
            left.WritableIndicatorCount,
            right.WritableIndicatorCount);
    }

    // 비교 항목 생성 및 민감 정보 출력 제한
    private sealed class ActionWriter
    {
        private readonly MsiPackageComparisonResult result;
        private readonly int maxItems;

        public bool LimitReached =>
            result.ComparisonLimitReached;

        public ActionWriter(
            MsiPackageComparisonResult result,
            int maxItems)
        {
            this.result = result;
            this.maxItems = maxItems;
        }

        public void Compare(
            MsiPackageComparisonCategory category,
            string key,
            string name,
            object? left,
            object? right)
        {
            bool matched = Equals(left, right);

            Add(
                category,
                key,
                name,
                left,
                right,
                matched
                    ? MsiPackageComparisonItemStatus.Match
                    : MsiPackageComparisonItemStatus.DifferenceObserved,
                "기존 관측값을 비교했습니다.");
        }

        public void CompareRedacted(
            MsiPackageComparisonCategory category,
            string key,
            string name,
            string? left,
            string? right)
        {
            bool matched = string.Equals(
                left,
                right,
                StringComparison.Ordinal);

            Add(
                category,
                key,
                name,
                "(redacted)",
                "(redacted)",
                matched
                    ? MsiPackageComparisonItemStatus.Match
                    : MsiPackageComparisonItemStatus.DifferenceObserved,
                "원본 문자열을 비교했으며 출력값은 보호합니다.");
        }

        public void Unavailable(
            MsiPackageComparisonCategory category,
            string key,
            string name,
            string reason)
        {
            Add(
                category,
                key,
                name,
                "(unavailable)",
                "(unavailable)",
                MsiPackageComparisonItemStatus.Unavailable,
                reason);
        }

        public void Add(
            MsiPackageComparisonCategory category,
            string key,
            string name,
            object? left,
            object? right,
            MsiPackageComparisonItemStatus status,
            string reason)
        {
            if (result.Items.Count >= maxItems)
            {
                result.ComparisonLimitReached = true;
                return;
            }

            result.Items.Add(
                new MsiPackageComparisonItem
                {
                    Category = category,
                    Key = key,
                    Name = name,
                    LeftValue = Display(left),
                    RightValue = Display(right),
                    Status = status,
                    Reason = reason
                });
        }

        private static string Display(object? value)
        {
            return value is null
                ? "(null)"
                : Convert.ToString(
                    value,
                    CultureInfo.InvariantCulture) ?? "";
        }
    }
}
