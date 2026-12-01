using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace MSIRiskAnalyzer;

// 다중 MSI 분석 및 비교 세션 관리
public static class MsiMultiAnalysisEngine
{
    // 패키지 쌍별 제한 외에 세션 전체 비교량도 제한
    public const int MaxTotalComparisonItems = 100000;

    public static MsiMultiAnalysisResult Analyze(
        IEnumerable<string?>? paths,
        MsiMultiAnalysisOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new MsiMultiAnalysisOptions();

        // 실행 중 설정 변경의 영향을 줄이기 위해 값 복사
        int maxPackages = options.MaxPackages;
        int maxItems = options.MaxComparisonItemsPerPair;
        bool includeAcl = options.IncludeAclAnalysis;
        var mode = options.ComparisonMode;

        var result = new MsiMultiAnalysisResult
        {
            ComparisonMode = mode,
            AclAnalysisRequested = includeAcl
        };

        try
        {
            AddLimitations(result);

            // 입력 및 옵션 검증
            if (paths is null ||
                maxPackages < 2 ||
                maxPackages >
                    MsiMultiAnalysisOptions.AbsoluteMaxPackages ||
                maxItems < 1 ||
                maxItems >
                    MsiMultiAnalysisOptions.AbsoluteMaxComparisonItemsPerPair ||
                !Enum.IsDefined(typeof(MsiMultiComparisonMode), mode))
            {
                result.Status =
                    MsiMultiAnalysisStatus.InvalidInput;

                result.Reason =
                    "입력 경로 또는 분석 설정이 유효하지 않습니다.";

                return result;
            }

            var uniquePaths = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);

            var acceptedPaths = new List<string>();

            // 입력 열거 자체도 제한하여 과도한 입력 방지
            int inputLimit = maxPackages * 4;

            foreach (string? path in paths)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (result.RequestedPackageCount >= inputLimit)
                {
                    result.PackageLimitReached = true;

                    result.Warnings.Add(
                        "입력 열거 제한에 도달했습니다.");

                    break;
                }

                result.RequestedPackageCount++;

                if (!TryNormalizePath(
                    path,
                    out string normalized))
                {
                    result.InvalidInputCount++;
                    continue;
                }

                if (!uniquePaths.Add(normalized))
                {
                    result.DuplicateInputCount++;
                    continue;
                }

                if (acceptedPaths.Count >= maxPackages)
                {
                    result.PackageLimitReached = true;
                    result.SkippedInputCount++;
                    continue;
                }

                acceptedPaths.Add(normalized);
            }

            if (acceptedPaths.Count < 2)
            {
                result.Status =
                    MsiMultiAnalysisStatus.InvalidInput;

                result.Reason =
                    "서로 다른 MSI 경로가 두 개 이상 필요합니다.";

                return result;
            }

            // 패키지별 독립적인 분석 수행
            foreach (string path in acceptedPaths)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var package = MsiPackageAnalyzer.Analyze(
                    path,
                    includeAcl);

                result.Packages.Add(package);
            }

            cancellationToken.ThrowIfCancellationRequested();

            // 비교 가능한 패키지만 조합 생성에 사용
            var usable = result.Packages
                .Where(IsUsable)
                .ToList();

            if (usable.Count < 2)
            {
                result.Status =
                    MsiMultiAnalysisStatus.InsufficientEvidence;

                result.Reason =
                    "비교 가능한 패키지 분석 결과가 부족합니다.";

                return result;
            }

            int totalItems = 0;

            if (mode == MsiMultiComparisonMode.Baseline)
            {
                // 첫 번째 분석 가능한 패키지를 기준으로 사용
                var baseline = usable[0];

                result.BaselinePackageAnalysisId =
                    baseline.PackageAnalysisId;

                if (baseline.PackageAnalysisId !=
                    result.Packages[0].PackageAnalysisId)
                {
                    result.Warnings.Add(
                        "첫 번째 입력의 증거 부족으로 기준 패키지가 변경되었습니다.");
                }

                for (int i = 1; i < usable.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    if (!AppendComparison(
                        result,
                        baseline,
                        usable[i],
                        maxItems,
                        ref totalItems))
                    {
                        break;
                    }
                }
            }
            else
            {
                // 모든 고유 패키지 조합을 한 번씩 비교
                bool stop = false;

                for (int i = 0; i < usable.Count - 1; i++)
                {
                    for (int j = i + 1; j < usable.Count; j++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        if (!AppendComparison(
                            result,
                            usable[i],
                            usable[j],
                            maxItems,
                            ref totalItems))
                        {
                            stop = true;
                            break;
                        }
                    }

                    if (stop)
                        break;
                }
            }

            cancellationToken.ThrowIfCancellationRequested();

            FinalizeStatus(result);
        }
        catch (OperationCanceledException)
        {
            result.Status =
                MsiMultiAnalysisStatus.Cancelled;

            result.Reason =
                "분석이 취소되었습니다. 수집된 결과만 유지합니다.";
        }
        catch (Exception ex)
        {
            result.Status =
                MsiMultiAnalysisStatus.Failed;

            result.Reason =
                "다중 MSI 분석 실패: " +
                ex.GetType().Name;
        }
        finally
        {
            result.CompletedUtc = DateTimeOffset.UtcNow;
        }

        return result;
    }

    // 경로 형식 확인 및 중복 검사용 정규화
    // 실제 파일 접근 검증은 기존 해시 분석기가 담당
    private static bool TryNormalizePath(
        string? path,
        out string normalized)
    {
        normalized = "";

        if (string.IsNullOrWhiteSpace(path))
            return false;

        try
        {
            if (!Path.IsPathFullyQualified(path))
                return false;

            if (!string.Equals(
                Path.GetExtension(path),
                ".msi",
                StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // 일반적인 로컬 드라이브 절대 경로만 허용
            if (path.Length < 3 ||
                !char.IsAsciiLetter(path[0]) ||
                path[1] != ':' ||
                (path[2] != '\\' && path[2] != '/'))
            {
                return false;
            }

            // ADS 및 추가 콜론 경로 차단
            if (path.IndexOf(':', 2) >= 0)
                return false;

            normalized = Path.GetFullPath(path);

            return true;
        }
        catch
        {
            return false;
        }
    }

    // 안정적인 관측 결과를 확보한 패키지만 비교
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

    // 전체 세션 제한을 적용하여 비교 결과 추가
    private static bool AppendComparison(
        MsiMultiAnalysisResult result,
        MsiPackageAnalysisResult left,
        MsiPackageAnalysisResult right,
        int maxItems,
        ref int totalItems)
    {
        int remaining =
            MaxTotalComparisonItems - totalItems;

        if (remaining <= 0)
        {
            result.ComparisonLimitReached = true;

            result.Warnings.Add(
                "세션 전체 비교 항목 제한에 도달했습니다.");

            return false;
        }

        int effectiveLimit =
            Math.Min(maxItems, remaining);

        var comparison = MsiPackageComparer.Compare(
            left,
            right,
            effectiveLimit);

        result.Comparisons.Add(comparison);

        totalItems += comparison.ComparisonCount;

        if (comparison.ComparisonLimitReached)
        {
            result.ComparisonLimitReached = true;
        }

        return true;
    }

    // 전체 세션 상태 결정
    private static void FinalizeStatus(
        MsiMultiAnalysisResult result)
    {
        bool hasObservations =
            result.Comparisons.Any(x =>
                (x.Status ==
                    MsiPackageComparisonStatus.ObservationsMatched ||
                 x.Status ==
                    MsiPackageComparisonStatus.DifferencesObserved ||
                 x.Status ==
                    MsiPackageComparisonStatus.Partial) &&
                x.Items.Any(item =>
                    item.Category !=
                        MsiPackageComparisonCategory.AnalysisCoverage &&
                    (item.Status ==
                        MsiPackageComparisonItemStatus.Match ||
                     item.IsDifference)));

        if (!hasObservations)
        {
            result.Status =
                MsiMultiAnalysisStatus.InsufficientEvidence;

            result.Reason =
                "유효한 패키지 비교 관측값을 확보하지 못했습니다.";

            return;
        }

        bool incomplete =
            result.InvalidInputCount > 0 ||
            result.DuplicateInputCount > 0 ||
            result.SkippedInputCount > 0 ||
            result.PackageLimitReached ||
            result.ComparisonLimitReached ||
            result.Packages.Any(x =>
                x.Status !=
                    MsiPackageAnalysisStatus.Completed) ||
            result.Comparisons.Any(x =>
                x.Status !=
                    MsiPackageComparisonStatus.ObservationsMatched &&
                x.Status !=
                    MsiPackageComparisonStatus.DifferencesObserved);

        result.Status = incomplete
            ? MsiMultiAnalysisStatus.Partial
            : MsiMultiAnalysisStatus.Completed;

        result.Reason = incomplete
            ? "다중 MSI 비교를 수행했지만 일부 분석 범위가 제한되었습니다."
            : "요청된 다중 MSI 관측값 비교를 완료했습니다.";
    }

    // 다중 MSI 비교 결과의 해석 범위
    private static void AddLimitations(
        MsiMultiAnalysisResult result)
    {
        result.Limitations.Add(
            "각 MSI 패키지는 독립적으로 읽기 전용 분석합니다.");

        result.Limitations.Add(
            "동일 경로 입력은 대소문자를 구분하지 않고 중복 제거합니다.");

        result.Limitations.Add(
            "서로 다른 경로의 동일 파일은 해시 관측값으로 비교합니다.");

        result.Limitations.Add(
            "경로 정규화만으로 모든 파일 별칭을 식별하지는 못합니다.");

        result.Limitations.Add(
            "분석 실패 및 접근 제한 결과는 패키지 목록에 유지합니다.");

        result.Limitations.Add(
            "비교 가능한 패키지만 비교 조합에 포함합니다.");

        result.Limitations.Add(
            "기준 패키지는 첫 번째 분석 가능한 입력입니다.");

        result.Limitations.Add(
            "세션 전체 비교 항목은 최대 100000개로 제한합니다.");

        result.Limitations.Add(
            "취소 요청은 패키지 및 비교 작업 사이에서 확인합니다.");

        result.Limitations.Add(
            "실제 설치, 복구 또는 CustomAction 실행은 수행하지 않습니다.");

        result.Limitations.Add(
            "패키지 간 관측 차이는 실제 위험도 순위를 의미하지 않습니다.");

        result.Limitations.Add(
            "기존 위험 판정 및 권한상승 검증 상태를 변경하지 않습니다.");

        result.Limitations.Add(
            "Property 및 실행 명령의 원본 문자열은 보고서 출력에서 보호해야 합니다.");
    }
}
