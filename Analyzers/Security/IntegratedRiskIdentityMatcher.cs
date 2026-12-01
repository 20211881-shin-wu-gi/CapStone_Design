namespace MSIRiskAnalyzer;

// 증거 식별 문자열의 일치 여부를 보수적으로 비교
public static class IntegratedRiskIdentityMatcher
{
    public static IntegratedRiskEvidenceStatus CompareProductCode(
        string? expected,
        string? observed)
    {
        if (string.IsNullOrWhiteSpace(expected) ||
            string.IsNullOrWhiteSpace(observed))
        {
            return IntegratedRiskEvidenceStatus.InsufficientEvidence;
        }

        if (!Guid.TryParse(expected, out var first) ||
            !Guid.TryParse(observed, out var second) ||
            first == Guid.Empty ||
            second == Guid.Empty)
        {
            return IntegratedRiskEvidenceStatus.Invalid;
        }

        return first == second
            ? IntegratedRiskEvidenceStatus.Satisfied
            : IntegratedRiskEvidenceStatus.Conflicting;
    }

    public static IntegratedRiskEvidenceStatus CompareActionName(
        string? expected,
        string? observed)
    {
        if (string.IsNullOrWhiteSpace(expected) ||
            string.IsNullOrWhiteSpace(observed))
        {
            return IntegratedRiskEvidenceStatus.InsufficientEvidence;
        }

        if (expected.Any(char.IsControl) ||
            observed.Any(char.IsControl))
        {
            return IntegratedRiskEvidenceStatus.Invalid;
        }

        // MSI 식별자 비교에서 임의의 대소문자 변환을 하지 않음
        return string.Equals(
            expected,
            observed,
            StringComparison.Ordinal)
            ? IntegratedRiskEvidenceStatus.Satisfied
            : IntegratedRiskEvidenceStatus.Conflicting;
    }

    public static IntegratedRiskEvidenceStatus ComparePath(
        string? expected,
        string? observed)
    {
        if (string.IsNullOrWhiteSpace(expected) ||
            string.IsNullOrWhiteSpace(observed))
        {
            return IntegratedRiskEvidenceStatus.InsufficientEvidence;
        }

        if (!TryNormalizePath(expected, out var first) ||
            !TryNormalizePath(observed, out var second))
        {
            return IntegratedRiskEvidenceStatus.Invalid;
        }

        // 경로 문자열 일치이며 실제 파일 객체 동일성 검증은 아님
        return string.Equals(
            first,
            second,
            StringComparison.OrdinalIgnoreCase)
            ? IntegratedRiskEvidenceStatus.Satisfied
            : IntegratedRiskEvidenceStatus.Conflicting;
    }

    public static IntegratedRiskEvidenceStatus ComparePackage(
        string? expectedPath,
        string? expectedProductCode,
        string? observedPath,
        string? observedProductCode)
    {
        var pathStatus = ComparePath(
            expectedPath,
            observedPath);

        var codeStatus = CompareProductCode(
            expectedProductCode,
            observedProductCode);

        if (pathStatus == IntegratedRiskEvidenceStatus.Invalid ||
            codeStatus == IntegratedRiskEvidenceStatus.Invalid)
        {
            return IntegratedRiskEvidenceStatus.Invalid;
        }

        if (pathStatus == IntegratedRiskEvidenceStatus.Conflicting ||
            codeStatus == IntegratedRiskEvidenceStatus.Conflicting)
        {
            return IntegratedRiskEvidenceStatus.Conflicting;
        }

        // ProductCode만 같은 다른 MSI 파일을 동일 패키지로 간주하지 않음
        if (pathStatus == IntegratedRiskEvidenceStatus.Satisfied &&
            codeStatus == IntegratedRiskEvidenceStatus.Satisfied)
        {
            return IntegratedRiskEvidenceStatus.Satisfied;
        }

        return IntegratedRiskEvidenceStatus.InsufficientEvidence;
    }

    public static bool TryNormalizePath(
        string? value,
        out string normalized)
    {
        normalized = "";

        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 32767 ||
            value.Any(char.IsControl))
        {
            return false;
        }

        // 공백 제거로 다른 파일 경로가 합쳐지는 것을 방지
        if (!string.Equals(
            value,
            value.Trim(),
            StringComparison.Ordinal))
        {
            return false;
        }

        var path = value.Replace('/', '\\');

        // 드라이브 문자 기반 절대 경로만 허용
        if (path.Length < 3 ||
            !char.IsAsciiLetter(path[0]) ||
            path[1] != ':' ||
            path[2] != '\\')
        {
            return false;
        }

        // ADS, 와일드카드, 장치 경로 및 미해결 속성 제한
        if (path.IndexOf(':', 2) >= 0 ||
            path.IndexOfAny(
                new[] { '*', '?', '"', '<', '>', '|', '%', '[', ']' }) >= 0)
        {
            return false;
        }

        // 경로 별칭 및 상대 경로 구성 요소를 보수적으로 제한
        var segments = path.Substring(3).Split('\\');

        foreach (var segment in segments)
        {
            if (segment.Length == 0)
                continue;

            if (segment == "." ||
                segment == ".." ||
                segment.EndsWith(".") ||
                segment.EndsWith(" "))
            {
                return false;
            }

            var name = segment.Split('.')[0];

            if (name.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (name.Length == 4 &&
                (name.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
                 name.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
                "123456789¹²³".Contains(name[3]))
            {
                return false;
            }
        }

        try
        {
            // 파일을 열거나 변경하지 않고 경로 문자열만 정규화
            normalized = Path.GetFullPath(path);

            if (normalized.Length > 3)
                normalized = normalized.TrimEnd('\\');

            return true;
        }
        catch (Exception ex) when (
            ex is ArgumentException ||
            ex is NotSupportedException ||
            ex is IOException)
        {
            return false;
        }
    }
}
