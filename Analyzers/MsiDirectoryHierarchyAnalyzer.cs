using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI 디렉터리 계층 구조 분석 모듈
internal static class MsiDirectoryHierarchyAnalyzer
{
    // 전체 디렉터리의 계층 관계 분석
    public static void Analyze(
        List<MsiDirectoryInfo> directories)
    {
        var directoryMap =
            new Dictionary<string, MsiDirectoryInfo>(
                StringComparer.Ordinal);

        var duplicateKeys =
            new HashSet<string>(StringComparer.Ordinal);

        // 디렉터리 식별 키를 기준으로 조회 구조 생성
        foreach (MsiDirectoryInfo directory in directories)
        {
            if (string.IsNullOrWhiteSpace(directory.Directory))
                continue;

            if (!directoryMap.TryAdd(
                directory.Directory, directory))
            {
                duplicateKeys.Add(directory.Directory);
            }
        }

        // 개별 디렉터리의 계층 구조 분석
        foreach (MsiDirectoryInfo directory in directories)
        {
            AnalyzeDirectory(
                directory,
                directoryMap,
                duplicateKeys);
        }
    }

    // 개별 디렉터리에서 루트까지 상위 관계 추적
    private static void AnalyzeDirectory(
        MsiDirectoryInfo directory,
        Dictionary<string, MsiDirectoryInfo> directoryMap,
        HashSet<string> duplicateKeys)
    {
        directory.HierarchyStatus = "NOT ANALYZED";
        directory.HierarchyPath = "";
        directory.HierarchyDepth = null;
        directory.HierarchyAnalysisReason = "";

        var visited =
            new HashSet<string>(StringComparer.Ordinal);

        var path = new List<string>();

        MsiDirectoryInfo current = directory;

        while (true)
        {
            string key = current.Directory;

            // 비어 있거나 중복된 식별 키 확인
            if (string.IsNullOrWhiteSpace(key) ||
                duplicateKeys.Contains(key))
            {
                SetFailure(
                    directory,
                    "INVALID DIRECTORY",
                    $"유효하지 않은 디렉터리 키: {key}");

                return;
            }

            // 이미 방문한 디렉터리인지 확인
            if (!visited.Add(key))
            {
                SetFailure(
                    directory,
                    "CIRCULAR REFERENCE",
                    $"순환 참조가 발견되었습니다: {key}");

                return;
            }

            path.Add(key);

            // 상위 디렉터리가 없는 경우 루트 확인
            if (string.IsNullOrEmpty(
                current.ParentDirectory))
            {
                if (key != "TARGETDIR")
                {
                    SetFailure(
                        directory,
                        "INVALID ROOT",
                        $"TARGETDIR이 아닌 루트: {key}");

                    return;
                }

                // 루트부터 현재 디렉터리 순서로 변경
                path.Reverse();

                directory.HierarchyStatus = "RESOLVED";

                directory.HierarchyPath =
                    string.Join(" -> ", path);

                directory.HierarchyDepth =
                    path.Count - 1;

                directory.HierarchyAnalysisReason =
                    "디렉터리 계층 구조 분석을 완료했습니다.";

                return;
            }

            // TARGETDIR은 상위 디렉터리를 가지면 안 됨
            if (key == "TARGETDIR")
            {
                SetFailure(
                    directory,
                    "INVALID ROOT",
                    "TARGETDIR에 상위 디렉터리가 지정되어 있습니다.");

                return;
            }

            // 상위 디렉터리 조회
            if (!directoryMap.TryGetValue(
                current.ParentDirectory,
                out MsiDirectoryInfo? parent))
            {
                SetFailure(
                    directory,
                    "MISSING PARENT",
                    $"상위 디렉터리를 찾을 수 없습니다: " +
                    current.ParentDirectory);

                return;
            }

            current = parent;
        }
    }

    // 계층 구조 분석 실패 상태 저장
    private static void SetFailure(
        MsiDirectoryInfo directory,
        string status,
        string reason)
    {
        directory.HierarchyStatus = status;
        directory.HierarchyPath = "";
        directory.HierarchyDepth = null;
        directory.HierarchyAnalysisReason = reason;
    }
}