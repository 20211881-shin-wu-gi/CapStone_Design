using System;
using System.Collections.Generic;
using System.IO;

namespace MSIRiskAnalyzer;

// MSI 설치 대상 디렉터리 경로 추정 모듈
internal static class MsiDirectoryPathResolver
{
    // 전체 디렉터리의 예상 설치 경로 분석
    public static void Analyze(
        List<MsiDirectoryInfo> directories)
    {
        var directoryMap =
            new Dictionary<string, MsiDirectoryInfo>(
                StringComparer.Ordinal);

        foreach (MsiDirectoryInfo directory in directories)
        {
            directoryMap.TryAdd(
                directory.Directory, directory);
        }

        foreach (MsiDirectoryInfo directory in directories)
        {
            Resolve(directory, directoryMap);
        }
    }

    // 개별 디렉터리의 예상 설치 경로 해석
    private static void Resolve(
        MsiDirectoryInfo directory,
        Dictionary<string, MsiDirectoryInfo> directoryMap)
    {
        directory.EstimatedTargetPath = "";
        directory.RuntimePathVerificationRequired = true;

        // 정상적인 계층 구조인지 확인
        if (directory.HierarchyStatus != "RESOLVED")
        {
            SetResult(
                directory,
                "INVALID",
                "정상적인 디렉터리 계층 구조가 아닙니다.");

            return;
        }

        var segments = new List<string>();

        MsiDirectoryInfo current = directory;

        // 비정상적인 순환 참조에 대한 추가 방어
        var visited =
            new HashSet<string>(StringComparer.Ordinal);

        while (true)
        {
            if (!visited.Add(current.Directory))
            {
                SetResult(
                    directory,
                    "INVALID",
                    "경로 해석 중 순환 참조가 발견되었습니다.");

                return;
            }

            // DefaultDir 해석 상태 확인
            if (!current.IsDefaultDirValid)
            {
                SetResult(
                    directory,
                    "INVALID",
                    $"DefaultDir 해석 실패: {current.Directory}");

                return;
            }

            // Windows 표준 디렉터리 확인
            string? basePath =
                GetStandardDirectory(current.Directory);

            if (!string.IsNullOrWhiteSpace(basePath))
            {
                try
                {
                    // 상위 디렉터리부터 경로 구성
                    segments.Reverse();

                    string path = basePath;

                    foreach (string segment in segments)
                    {
                        path = Path.Combine(path, segment);
                    }

                    directory.EstimatedTargetPath = path;

                    SetResult(
                        directory,
                        "ESTIMATED",
                        "현재 Windows 환경을 기준으로 " +
                        "예상 설치 경로를 계산했습니다.");
                }
                catch (Exception ex)
                {
                    SetResult(
                        directory,
                        "INVALID",
                        $"경로 구성 실패: {ex.Message}");
                }

                return;
            }

            // TARGETDIR은 실행 시점에 결정될 수 있음
            if (current.Directory == "TARGETDIR")
            {
                SetResult(
                    directory,
                    "RUNTIME REQUIRED",
                    "TARGETDIR의 실제 경로는 " +
                    "설치 실행 시점의 정보가 필요합니다.");

                return;
            }

            // 상위 디렉터리와 동일한 위치인 경우 생략
            if (!current.IsTargetParentDirectory)
            {
                string name = current.TargetName;

                // 경로 이동 또는 잘못된 이름 방지
                if (!IsSupportedDirectoryName(name))
                {
                    SetResult(
                        directory,
                        "UNSUPPORTED",
                        $"지원하지 않는 디렉터리 이름: {name}");

                    return;
                }

                segments.Add(name);
            }

            // 상위 디렉터리 조회
            if (!directoryMap.TryGetValue(
                current.ParentDirectory,
                out MsiDirectoryInfo? parent))
            {
                SetResult(
                    directory,
                    "UNRESOLVED",
                    "상위 디렉터리 경로를 해석할 수 없습니다.");

                return;
            }

            current = parent;
        }
    }

    // Windows 표준 디렉터리의 현재 환경 경로 조회
    private static string? GetStandardDirectory(string key)
    {
        return key switch
        {
            "ProgramFilesFolder" =>
                Environment.GetFolderPath(
                    Environment.Is64BitOperatingSystem
                        ? Environment.SpecialFolder.ProgramFilesX86
                        : Environment.SpecialFolder.ProgramFiles),

            "ProgramFiles64Folder" =>
                Environment.Is64BitOperatingSystem
                    ? Environment.GetEnvironmentVariable(
                        "ProgramW6432")
                    : null,

            "CommonFilesFolder" =>
                Environment.GetFolderPath(
                    Environment.Is64BitOperatingSystem
                        ? Environment.SpecialFolder.CommonProgramFilesX86
                        : Environment.SpecialFolder.CommonProgramFiles),

            "CommonFiles64Folder" =>
                Environment.Is64BitOperatingSystem
                    ? Environment.GetEnvironmentVariable(
                        "CommonProgramW6432")
                    : null,

            "WindowsFolder" =>
                Environment.GetFolderPath(
                    Environment.SpecialFolder.Windows),

            "SystemFolder" =>
                Environment.GetFolderPath(
                    Environment.Is64BitOperatingSystem
                        ? Environment.SpecialFolder.SystemX86
                        : Environment.SpecialFolder.System),

            "System64Folder" =>
                Environment.Is64BitOperatingSystem
                    ? Environment.GetFolderPath(
                        Environment.SpecialFolder.Windows)
                        + @"\System32"
                    : null,

            "CommonAppDataFolder" =>
                Environment.GetFolderPath(
                    Environment.SpecialFolder.CommonApplicationData),

            // 사용자별 경로는 설치 대상 계정에 따라
            // 달라질 수 있으므로 여기서 확정하지 않음
            _ => null
        };
    }

    // 단일 디렉터리 이름으로 사용할 수 있는지 확인
    private static bool IsSupportedDirectoryName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return false;

        if (name == "." || name == "..")
            return false;

        if (name.EndsWith(".") || name.EndsWith(" "))
            return false;

        if (Path.IsPathRooted(name))
            return false;

        if (name.IndexOfAny(
            Path.GetInvalidFileNameChars()) >= 0)
        {
            return false;
        }

        // MSI 속성 참조 및 환경 변수 표현은
        // 실제 실행 시점의 정보가 필요하므로 제외
        if (name.Contains('[') ||
            name.Contains(']') ||
            name.Contains('%'))
        {
            return false;
        }

        return true;
    }

    // 경로 해석 상태 및 설명 저장
    private static void SetResult(
        MsiDirectoryInfo directory,
        string status,
        string reason)
    {
        directory.TargetPathStatus = status;
        directory.TargetPathAnalysisReason = reason;

        if (status != "ESTIMATED")
        {
            directory.EstimatedTargetPath = "";
        }
    }
}