using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace MSIRiskAnalyzer;

// 두 MSI 패키지의 정적 관측 결과 비교
public static class MsiPackageComparer
{
    public static MsiPackageComparisonResult Compare(
        MsiPackageAnalysisResult? left,
        MsiPackageAnalysisResult? right,
        int maxItems =
            MsiMultiAnalysisOptions.DefaultMaxComparisonItemsPerPair)
    {
        var result = new MsiPackageComparisonResult();

        try
        {
            AddLimitations(result);

            // 입력 및 비교 개수 제한 검증
            if (left is null ||
                right is null ||
                left.PackageAnalysisId == right.PackageAnalysisId ||
                maxItems < 1 ||
                maxItems >
                    MsiMultiAnalysisOptions.AbsoluteMaxComparisonItemsPerPair)
            {
                result.Status =
                    MsiPackageComparisonStatus.InvalidInput;

                result.Reason =
                    "유효한 두 패키지와 비교 개수 제한이 필요합니다.";

                return result;
            }

            result.LeftPackageAnalysisId =
                left.PackageAnalysisId;

            result.RightPackageAnalysisId =
                right.PackageAnalysisId;

            result.LeftPackagePath = left.MsiPath;
            result.RightPackagePath = right.MsiPath;

            var writer = new ComparisonWriter(
                result,
                maxItems);

            // 분석 결과의 비교 가능 여부 확인
            bool leftUsable = IsUsable(left);
            bool rightUsable = IsUsable(right);

            CompareCoverage(
                writer,
                left,
                right);

            if (!leftUsable || !rightUsable)
            {
                result.IdentityRelation =
                    MsiPackageIdentityRelation.InsufficientEvidence;

                result.IdentityReason =
                    "하나 이상의 패키지 분석 증거가 부족합니다.";

                result.Status =
                    MsiPackageComparisonStatus.InsufficientEvidence;

                result.Reason =
                    "안정적인 패키지 관측 결과를 확보하지 못했습니다.";

                return result;
            }

            // 패키지 식별 정보 및 해시 비교
            CompareIdentity(
                writer,
                result,
                left,
                right);

            // Directory 원본 레코드 비교
            CompareTable(
                writer,
                MsiPackageComparisonCategory.Directory,
                left.Directories,
                right.Directories,
                x => x.Directory,
                x => new (string Name, object? Value)[]
                {
                    ("ParentDirectory", x.ParentDirectory),
                    ("DefaultDir", x.DefaultDir)
                });

            // Component 원본 레코드 비교
            CompareTable(
                writer,
                MsiPackageComparisonCategory.Component,
                left.Components,
                right.Components,
                x => x.Component,
                x => new (string Name, object? Value)[]
                {
                    ("ComponentId", NormalizeGuid(x.ComponentId)),
                    ("DirectoryKey", x.DirectoryKey),
                    ("Attributes", x.Attributes),
                    ("Condition", x.Condition),
                    ("KeyPath", x.KeyPath)
                });

            // File 원본 레코드 비교
            CompareTable(
                writer,
                MsiPackageComparisonCategory.File,
                left.Files,
                right.Files,
                x => x.File,
                x => new (string Name, object? Value)[]
                {
                    ("ComponentKey", x.ComponentKey),
                    ("FileName", x.FileName),
                    ("FileSize", x.FileSize),
                    ("Version", x.Version),
                    ("Language", x.Language),
                    ("Attributes", x.Attributes),
                    ("Sequence", x.Sequence)
                });

            // 현재 분석 환경의 기본 관측 정보 비교
            CompareContext(result, left, right);

            // 기존 구조 비교의 제한 상태 연결
            result.ComparisonLimitReached =
                writer.LimitReached;

            // CustomAction 및 위험 지표 비교 추가
            if (!result.ComparisonLimitReached)
            {
                MsiPackageActionComparer.Append(
                    result,
                    left,
                    right,
                    maxItems);
            }

            if (result.ComparisonLimitReached)
            {
                result.Warnings.Add(
                    "비교 항목 제한에 도달하여 일부 비교가 생략되었습니다.");
            }

            FinalizeStatus(
                result,
                left,
                right,
                result.ComparisonLimitReached);
        }
        catch (Exception ex)
        {
            result.Status =
                MsiPackageComparisonStatus.Failed;

            result.Reason =
                "패키지 비교 실패: " +
                ex.GetType().Name;
        }
        finally
        {
            result.CompletedUtc = DateTimeOffset.UtcNow;
        }

        return result;
    }

    // 비교 가능한 패키지 분석 결과인지 확인
    private static bool IsUsable(
        MsiPackageAnalysisResult package)
    {
        return package.DatabaseOpened &&
            package.PackageHashesMatched &&
            !package.PackageContentChanged &&
            package.CompletedUtc.HasValue &&
            (package.Status ==
                MsiPackageAnalysisStatus.Completed ||
             package.Status ==
                MsiPackageAnalysisStatus.Partial);
    }

    // 분석 범위 차이는 별도 범주로 기록
    private static void CompareCoverage(
        ComparisonWriter writer,
        MsiPackageAnalysisResult left,
        MsiPackageAnalysisResult right)
    {
        var category =
            MsiPackageComparisonCategory.AnalysisCoverage;

        writer.CompareValue(
            category,
            "Package",
            "AnalysisStatus",
            left.Status,
            right.Status);

        writer.CompareValue(
            category,
            "Identity",
            "CollectionStatus",
            left.IdentityStatus,
            right.IdentityStatus);

        writer.CompareValue(
            category,
            "Directory",
            "CollectionStatus",
            left.Directories.Status,
            right.Directories.Status);

        writer.CompareValue(
            category,
            "Component",
            "CollectionStatus",
            left.Components.Status,
            right.Components.Status);

        writer.CompareValue(
            category,
            "File",
            "CollectionStatus",
            left.Files.Status,
            right.Files.Status);

        writer.CompareValue(
            category,
            "CustomAction",
            "CollectionStatus",
            left.CustomActions.Status,
            right.CustomActions.Status);

        writer.CompareValue(
            category,
            "CustomAction",
            "ActionAnalysisStatus",
            left.ActionAnalysisStatus,
            right.ActionAnalysisStatus);
    }

    // 패키지 식별 지표 비교
    private static void CompareIdentity(
        ComparisonWriter writer,
        MsiPackageComparisonResult result,
        MsiPackageAnalysisResult left,
        MsiPackageAnalysisResult right)
    {
        string? leftHash = left.FinalHash?.Sha256;
        string? rightHash = right.FinalHash?.Sha256;

        result.ContentHashesMatched =
            CompareOptionalString(
                leftHash,
                rightHash,
                StringComparison.OrdinalIgnoreCase);

        result.ProductCodesMatched =
            CompareOptionalGuid(
                left.ProductCode,
                right.ProductCode);

        result.UpgradeCodesMatched =
            CompareOptionalGuid(
                left.UpgradeCode,
                right.UpgradeCode);

        result.ProductVersionsMatched =
            CompareOptionalString(
                left.ProductVersion,
                right.ProductVersion,
                StringComparison.Ordinal);

        var identity =
            MsiPackageComparisonCategory.Identity;

        writer.CompareOptional(
            MsiPackageComparisonCategory.PackageHash,
            "Package",
            "SHA-256",
            leftHash,
            rightHash,
            result.ContentHashesMatched);

        writer.CompareOptional(
            identity,
            "Product",
            "ProductCode",
            left.ProductCode,
            right.ProductCode,
            result.ProductCodesMatched);

        writer.CompareOptional(
            identity,
            "Product",
            "UpgradeCode",
            left.UpgradeCode,
            right.UpgradeCode,
            result.UpgradeCodesMatched);

        writer.CompareOptional(
            identity,
            "Product",
            "ProductName",
            left.ProductName,
            right.ProductName,
            CompareOptionalString(
                left.ProductName,
                right.ProductName,
                StringComparison.Ordinal));

        writer.CompareOptional(
            identity,
            "Product",
            "ProductVersion",
            left.ProductVersion,
            right.ProductVersion,
            result.ProductVersionsMatched);

        // 동일 해시와 서로 다른 식별 정보가 관측된 경우
        bool identityConflict =
            result.ContentHashesMatched == true &&
            (result.ProductCodesMatched == false ||
             result.UpgradeCodesMatched == false ||
             result.ProductVersionsMatched == false ||
             CompareOptionalString(
                 left.ProductName,
                 right.ProductName,
                 StringComparison.Ordinal) == false);

        if (identityConflict)
        {
            result.IdentityRelation =
                MsiPackageIdentityRelation.ConflictingIndicators;

            result.IdentityReason =
                "동일 해시와 상충하는 제품 식별 지표가 관측되었습니다.";
        }
        else if (result.ContentHashesMatched == true)
        {
            result.IdentityRelation =
                MsiPackageIdentityRelation.MatchingContentHashes;

            result.IdentityReason =
                "두 패키지의 SHA-256 관측값이 일치합니다.";
        }
        else if (result.ContentHashesMatched == false &&
                 result.ProductCodesMatched == true)
        {
            result.IdentityRelation =
                MsiPackageIdentityRelation
                    .SameProductCodeDifferentContent;

            result.IdentityReason =
                "ProductCode는 같지만 패키지 해시가 다릅니다.";
        }
        else if (result.ProductCodesMatched == false &&
                 result.UpgradeCodesMatched == true)
        {
            result.IdentityRelation =
                MsiPackageIdentityRelation
                    .SameUpgradeCodeDifferentProductCode;

            result.IdentityReason =
                "UpgradeCode는 같지만 ProductCode가 다릅니다.";
        }
        else if (result.ProductCodesMatched == false)
        {
            result.IdentityRelation =
                MsiPackageIdentityRelation.DifferentProductCodes;

            result.IdentityReason =
                "서로 다른 ProductCode가 관측되었습니다.";
        }
        else
        {
            result.IdentityRelation =
                MsiPackageIdentityRelation.InsufficientEvidence;

            result.IdentityReason =
                "패키지 관계를 분류할 식별 증거가 부족합니다.";
        }
    }

    // 테이블 레코드를 기본 키 기준으로 비교
    private static void CompareTable<T>(
        ComparisonWriter writer,
        MsiPackageComparisonCategory category,
        MsiPackageTableResult<T> left,
        MsiPackageTableResult<T> right,
        Func<T, string> keySelector,
        Func<T, (string Name, object? Value)[]> fieldSelector)
    {
        if (writer.LimitReached)
            return;

        // 수집 실패를 빈 테이블로 처리하지 않음
        if (!left.CollectionComplete ||
            !right.CollectionComplete)
        {
            writer.Add(
                category,
                left.TableName,
                "TableComparison",
                left.Status,
                right.Status,
                MsiPackageComparisonItemStatus.Unavailable,
                "한쪽 이상의 테이블 수집이 완료되지 않았습니다.");

            return;
        }

        // 미존재 테이블에 레코드가 있으면 증거 충돌 처리
        if ((left.Status ==
                MsiPackageCollectionStatus.TableAbsent &&
             left.RecordCount > 0) ||
            (right.Status ==
                MsiPackageCollectionStatus.TableAbsent &&
             right.RecordCount > 0))
        {
            writer.Add(
                category,
                left.TableName,
                "TableConsistency",
                left.Status,
                right.Status,
                MsiPackageComparisonItemStatus.Ambiguous,
                "테이블 상태와 레코드 정보가 충돌합니다.");

            return;
        }

        writer.CompareValue(
            category,
            left.TableName,
            "TablePresence",
            left.Status,
            right.Status);

        writer.CompareValue(
            category,
            left.TableName,
            "RecordCount",
            left.RecordCount,
            right.RecordCount);

        // 기본 키는 대소문자를 구분하여 비교
        var leftGroups = left.Records
            .GroupBy(
                x => keySelector(x) ?? "",
                StringComparer.Ordinal)
            .ToDictionary(
                x => x.Key,
                x => x.ToList(),
                StringComparer.Ordinal);

        var rightGroups = right.Records
            .GroupBy(
                x => keySelector(x) ?? "",
                StringComparer.Ordinal)
            .ToDictionary(
                x => x.Key,
                x => x.ToList(),
                StringComparer.Ordinal);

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
                out var leftRecords);

            rightGroups.TryGetValue(
                key,
                out var rightRecords);

            int leftCount = leftRecords?.Count ?? 0;
            int rightCount = rightRecords?.Count ?? 0;

            // 빈 키 또는 중복 키는 임의로 연결하지 않음
            if (string.IsNullOrWhiteSpace(key) ||
                leftCount > 1 ||
                rightCount > 1)
            {
                writer.Add(
                    category,
                    key,
                    "RecordIdentity",
                    leftCount,
                    rightCount,
                    MsiPackageComparisonItemStatus.Ambiguous,
                    "기본 키가 비어 있거나 중복되었습니다.");

                continue;
            }

            // 한쪽에서만 관측된 레코드
            if (leftCount == 0 || rightCount == 0)
            {
                writer.Add(
                    category,
                    key,
                    "RecordPresence",
                    leftCount > 0 ? "Present" : "Absent",
                    rightCount > 0 ? "Present" : "Absent",
                    leftCount > 0
                        ? MsiPackageComparisonItemStatus.LeftOnly
                        : MsiPackageComparisonItemStatus.RightOnly,
                    "동일 기본 키가 한쪽 테이블에서만 관측되었습니다.");

                continue;
            }

            // 동일 기본 키 레코드의 원본 속성 비교
            var leftFields =
                fieldSelector(leftRecords![0]);

            var rightFields =
                fieldSelector(rightRecords![0]);

            for (int i = 0; i < leftFields.Length; i++)
            {
                if (writer.LimitReached)
                    break;

                writer.CompareValue(
                    category,
                    key,
                    leftFields[i].Name,
                    leftFields[i].Value,
                    rightFields[i].Value);
            }
        }
    }

    // 기본 분석 환경의 관측값 비교
    private static void CompareContext(
        MsiPackageComparisonResult result,
        MsiPackageAnalysisResult left,
        MsiPackageAnalysisResult right)
    {
        if (string.IsNullOrWhiteSpace(left.AnalysisComputer) ||
            string.IsNullOrWhiteSpace(right.AnalysisComputer) ||
            string.IsNullOrWhiteSpace(left.AnalysisUser) ||
            string.IsNullOrWhiteSpace(right.AnalysisUser) ||
            !left.IsAdministrator.HasValue ||
            !right.IsAdministrator.HasValue)
        {
            result.AnalysisContextsMatched = null;
            return;
        }

        result.AnalysisContextsMatched =
            string.Equals(
                left.AnalysisComputer,
                right.AnalysisComputer,
                StringComparison.OrdinalIgnoreCase) &&
            string.Equals(
                left.AnalysisUser,
                right.AnalysisUser,
                StringComparison.OrdinalIgnoreCase) &&
            left.IsAdministrator ==
                right.IsAdministrator;

        if (result.AnalysisContextsMatched == false)
        {
            result.Warnings.Add(
                "두 패키지의 기본 분석 환경이 다릅니다.");
        }
    }

    // 식별 정보가 없는 경우 일치 여부를 확정하지 않음
    private static bool? CompareOptionalGuid(
        Guid? left,
        Guid? right)
    {
        if (!left.HasValue ||
            !right.HasValue ||
            left.Value == Guid.Empty ||
            right.Value == Guid.Empty)
        {
            return null;
        }

        return left.Value == right.Value;
    }

    private static bool? CompareOptionalString(
        string? left,
        string? right,
        StringComparison comparison)
    {
        if (string.IsNullOrWhiteSpace(left) ||
            string.IsNullOrWhiteSpace(right))
        {
            return null;
        }

        return string.Equals(
            left,
            right,
            comparison);
    }

    // GUID 표기 형식 차이만으로 불일치가 발생하지 않도록 정규화
    private static string NormalizeGuid(string value)
    {
        return Guid.TryParse(value, out Guid parsed)
            ? parsed.ToString("D")
            : value;
    }

    // 전체 비교 상태 결정
    private static void FinalizeStatus(
        MsiPackageComparisonResult result,
        MsiPackageAnalysisResult left,
        MsiPackageAnalysisResult right,
        bool limitReached)
    {
        // 분석 범위 차이는 실제 패키지 구조 차이와 구분
        var observations = result.Items
            .Where(x =>
                x.Category !=
                    MsiPackageComparisonCategory.AnalysisCoverage)
            .ToList();

        bool hasObservation = observations.Any(x =>
            x.Status ==
                MsiPackageComparisonItemStatus.Match ||
            x.IsDifference);

        bool hasDifference =
            observations.Any(x => x.IsDifference);

        bool incomplete =
            limitReached ||
            result.UnavailableCount > 0 ||
            left.Status !=
                MsiPackageAnalysisStatus.Completed ||
            right.Status !=
                MsiPackageAnalysisStatus.Completed ||
            result.IdentityRelation ==
                MsiPackageIdentityRelation.ConflictingIndicators ||
            result.IdentityRelation ==
                MsiPackageIdentityRelation.InsufficientEvidence;

        if (!hasObservation)
        {
            result.Status =
                MsiPackageComparisonStatus.InsufficientEvidence;

            result.Reason =
                "비교 가능한 패키지 관측 정보가 부족합니다.";
        }
        else if (incomplete)
        {
            result.Status =
                MsiPackageComparisonStatus.Partial;

            result.Reason =
                "관측값을 비교했지만 일부 증거 또는 비교 범위가 제한되었습니다.";
        }
        else if (hasDifference)
        {
            result.Status =
                MsiPackageComparisonStatus.DifferencesObserved;

            result.Reason =
                "패키지 간 정적 관측값 차이가 확인되었습니다.";
        }
        else
        {
            result.Status =
                MsiPackageComparisonStatus.ObservationsMatched;

            result.Reason =
                "비교한 정적 관측값이 일치합니다.";
        }
    }

    // 비교 결과 생성 및 항목 수 제한 관리
    private sealed class ComparisonWriter
    {
        private readonly MsiPackageComparisonResult result;
        private readonly int maxItems;

        public bool LimitReached { get; private set; }

        public ComparisonWriter(
            MsiPackageComparisonResult result,
            int maxItems)
        {
            this.result = result;
            this.maxItems = maxItems;
        }

        public void CompareValue(
            MsiPackageComparisonCategory category,
            string key,
            string name,
            object? left,
            object? right)
        {
            // NULL과 빈 문자열은 내부 비교에서 구분
            bool equal = Equals(left, right);

            Add(
                category,
                key,
                name,
                left,
                right,
                equal
                    ? MsiPackageComparisonItemStatus.Match
                    : MsiPackageComparisonItemStatus
                        .DifferenceObserved,
                equal
                    ? "두 관측값이 일치합니다."
                    : "두 관측값이 다릅니다.");
        }

        public void CompareOptional(
            MsiPackageComparisonCategory category,
            string key,
            string name,
            object? left,
            object? right,
            bool? matched)
        {
            Add(
                category,
                key,
                name,
                left,
                right,
                matched switch
                {
                    true =>
                        MsiPackageComparisonItemStatus.Match,

                    false =>
                        MsiPackageComparisonItemStatus
                            .DifferenceObserved,

                    _ =>
                        MsiPackageComparisonItemStatus.Unavailable
                },
                matched.HasValue
                    ? "확보된 식별 관측값을 비교했습니다."
                    : "한쪽 이상의 식별 정보가 부족합니다.");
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
                LimitReached = true;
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

        // 비교값 표시 형식 통일
        private static string Display(object? value)
        {
            if (value is null)
                return "(null)";

            if (value is string text)
                return text.Length == 0
                    ? "(empty)"
                    : text;

            return Convert.ToString(
                value,
                CultureInfo.InvariantCulture) ?? "";
        }
    }

    // 비교 결과의 해석 범위 명시
    private static void AddLimitations(
        MsiPackageComparisonResult result)
    {
        result.Limitations.Add(
            "현재 수집된 MSI 정적 관측값을 비교합니다.");

        result.Limitations.Add(
            "동일 해시는 패키지 출처 및 진위를 증명하지 않습니다.");

        result.Limitations.Add(
            "동일 UpgradeCode만으로 실제 업그레이드 관계를 확정하지 않습니다.");

        result.Limitations.Add(
            "동일 기본 키만으로 실제 설치 리소스의 동일성을 확정하지 않습니다.");

        result.Limitations.Add(
            "기본 키가 변경된 레코드는 자동으로 동일 리소스로 연결하지 않습니다.");

        result.Limitations.Add(
            "File 테이블 비교는 내부 파일 내용의 해시 비교가 아닙니다.");

        result.Limitations.Add(
            "한쪽에만 존재하는 레코드는 실제 추가 또는 삭제 이력을 증명하지 않습니다.");

        result.Limitations.Add(
            "분석 범위 차이와 실제 패키지 구조 차이를 구분해야 합니다.");

        result.Limitations.Add(
            "기본 분석 환경 일치는 동일 토큰 및 ACL 상태를 보증하지 않습니다.");

        result.Limitations.Add(
            "CustomAction 원본 및 기존 위험 지표를 비교하지만 실제 실행은 검증하지 않습니다.");

        result.Limitations.Add(
            "Source, Target, Condition 및 시퀀스 원본 문자열은 비교 결과에 표시하지 않습니다.");

        result.Limitations.Add(
            "ACL 비교는 현재 환경의 기존 관측 상태 비교이며 실제 권한 변화의 검증이 아닙니다.");

        result.Limitations.Add(
            "위험 지표 개수 차이는 실제 위험도 순위를 의미하지 않습니다.");

        result.Limitations.Add(
            "관측 차이 개수만으로 실제 위험도 차이를 확정하지 않습니다.");

        result.Limitations.Add(
            "MSI 실행 및 기존 위험 판정 변경을 수행하지 않습니다.");
    }
}
