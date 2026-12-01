using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 토큰화된 MSI 실행 인수에서 요청 유형만 분류
public static class MsiExecutionOperationClassifier
{
    private const int MaxArguments = 1024;
    private const int MaxArgumentLength = 32768;

    // Windows Installer 복구 옵션의 허용 문자
    private static readonly Regex RepairOption =
        new(
            @"^/f[pocdaumsv]*$",
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(100));

    private static readonly Regex AdvertisementOption =
        new(
            @"^/j[um]?$",
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(100));

    // 실행 파일을 제외하고 분리된 인수만 전달받음
    public static MsiExecutionOperationResult ClassifyArguments(
        IEnumerable<string>? arguments)
    {
        var result = new MsiExecutionOperationResult
        {
            Source =
                MsiExecutionOperationSource.CommandLineArguments
        };

        result.Limitations.Add(
            "명령줄 옵션은 요청 유형의 지표이며 실제 수행 작업을 확정하지 않습니다.");

        result.Limitations.Add(
            "실행 파일의 신원과 명령줄의 출처는 별도로 검증해야 합니다.");

        result.Limitations.Add(
            "패키지 경로, 속성값 및 전체 명령줄은 결과에 저장하지 않습니다.");

        if (arguments is null)
        {
            result.Status =
                MsiExecutionClassificationStatus.InvalidInput;

            result.Reason = "실행 인수가 제공되지 않았습니다.";

            return result;
        }

        int count = 0;
        bool skipValue = false;

        foreach (string argument in arguments)
        {
            count++;

            if (count > MaxArguments ||
                argument is null ||
                argument.Length > MaxArgumentLength)
            {
                result.Status =
                    MsiExecutionClassificationStatus.InvalidInput;

                result.Operation = MsiExecutionOperation.Unknown;

                result.Reason = "실행 인수의 허용 범위를 초과했습니다.";

                return result;
            }

            // 이전 옵션의 값은 실행 유형으로 해석하지 않음
            if (skipValue)
            {
                // 값이 필요한 위치에 다른 옵션이 나타나면
                // 정상적인 실행 요청으로 분류하지 않음
                if (string.IsNullOrWhiteSpace(argument) ||
                    argument.TrimStart().StartsWith('/'))
                {
                    result.Operation =
                        MsiExecutionOperation.Unknown;

                    result.Status =
                        MsiExecutionClassificationStatus.InvalidInput;

                    result.Reason =
                        "옵션의 대상 인수가 누락되었거나 잘못되었습니다.";

                    return result;
                }

                skipValue = false;
                continue;
            }

            string token = argument.Trim();

            if (token.Length == 0)
                continue;

            // MSI 속성값은 실행 옵션으로 해석하지 않음
            if (token.Contains('='))
                continue;

            if (!token.StartsWith('/'))
                continue;

            string option = token.ToLowerInvariant();

            // 로그 경로 및 기타 옵션의 값은 분류 대상에서 제외
            if (IsValueOption(option))
            {
                skipValue = true;
                continue;
            }

            MsiExecutionOperation operation =
                ClassifyOption(option);

            if (operation == MsiExecutionOperation.Unknown)
                continue;

            if (!result.Candidates.Contains(operation))
            {
                result.Candidates.Add(operation);
                result.Indicators.Add(operation.ToString());
            }

            // 서비스 실행을 제외한 작업 옵션은 대상 인수를 사용
            if (operation != MsiExecutionOperation.Service)
                skipValue = true;
        }

        if (result.Candidates.Count == 0)
        {
            result.Operation = MsiExecutionOperation.Unknown;

            result.Status =
                MsiExecutionClassificationStatus.InsufficientEvidence;

            result.Reason =
                "지원하는 MSI 실행 유형 지표를 찾지 못했습니다.";

            return result;
        }

        if (result.Candidates.Count > 1)
        {
            result.Operation =
                MsiExecutionOperation.Ambiguous;

            result.Status =
                MsiExecutionClassificationStatus.ConflictingEvidence;

            result.Reason =
                "서로 다른 MSI 실행 유형 지표가 발견되었습니다.";

            return result;
        }

        if (skipValue)
        {
            result.Operation = MsiExecutionOperation.Unknown;

            result.Status =
                MsiExecutionClassificationStatus.InvalidInput;

            result.Reason =
                "값이 필요한 실행 옵션의 대상 인수가 누락되었습니다.";

            return result;
        }

        result.Operation = result.Candidates[0];

        result.Status =
            MsiExecutionClassificationStatus.Classified;

        result.Reason =
            "분리된 명령줄 인수에서 실행 요청 유형을 분류했습니다.";

        return result;
    }

    // 개별 옵션의 의미 분류
    private static MsiExecutionOperation ClassifyOption(
        string option)
    {
        if (option is "/i" or "/package")
            return MsiExecutionOperation.Install;

        if (option is "/x" or "/uninstall")
            return MsiExecutionOperation.Uninstall;

        if (option == "/a")
            return MsiExecutionOperation.AdministrativeInstall;

        if (option is "/p" or "/update")
            return MsiExecutionOperation.Patch;

        if (option == "/v")
            return MsiExecutionOperation.Service;

        if (RepairOption.IsMatch(option))
            return MsiExecutionOperation.Repair;

        if (AdvertisementOption.IsMatch(option))
            return MsiExecutionOperation.Advertisement;

        return MsiExecutionOperation.Unknown;
    }

    // 별도의 값을 사용하는 대표적인 옵션
    private static bool IsValueOption(string option)
    {
        if (option is "/log" or "/t" or "/g")
            return true;

        // 로그 옵션과 뒤따르는 로그 파일 경로 제외
        if (option.StartsWith("/l"))
        {
            string suffix = option[2..];

            return suffix.All(
                c => "iwea rucmopvx+!*"
                    .Replace(" ", "")
                    .Contains(c));
        }

        return false;
    }
}
