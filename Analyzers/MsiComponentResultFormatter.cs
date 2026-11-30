using System.Text;

namespace MSIRiskAnalyzer;

// MSI Component 분석 결과 출력 담당
public static class MsiComponentResultFormatter
{
    // 개별 Component 분석 결과 추가
    public static void Append(
        StringBuilder output,
        MsiComponentInfo component)
    {
        // Component 원본 정보
        output.AppendLine(
            $"Component Key : {component.Component}");

        output.AppendLine(
            $"Component ID  : {Display(component.ComponentId)}");

        output.AppendLine(
            $"Directory Key : {Display(component.DirectoryKey)}");

        output.AppendLine(
            $"Attributes    : {component.Attributes?.ToString() ?? "(null)"}");

        output.AppendLine(
            $"Attributes Hex: {(component.Attributes.HasValue
                ? $"0x{component.Attributes.Value:X4}"
                : "(null)")}");

        output.AppendLine(
            $"Condition     : {Display(component.Condition)}");

        output.AppendLine(
            $"KeyPath       : {Display(component.KeyPath)}");

        // Attributes 비트 플래그 해석 결과
        output.AppendLine();
        output.AppendLine("[COMPONENT ATTRIBUTES ANALYSIS]");

        output.AppendLine(
            $"Attributes Status: {component.AttributesStatus}");

        output.AppendLine(
            $"Attributes Reason: {component.AttributesAnalysisReason}");

        // 해석 가능한 원본 속성값이 존재하는 경우에만 출력
        if (component.Attributes.HasValue &&
            component.Attributes.Value >= 0)
        {
            output.AppendLine(
                $"LocalOnly: {component.IsLocalOnly}");

            output.AppendLine(
                $"SourceOnly: {component.IsSourceOnly}");

            output.AppendLine(
                $"Optional: {component.IsOptional}");

            output.AppendLine(
                $"RegistryKeyPath: {component.IsRegistryKeyPath}");

            output.AppendLine(
                $"SharedDllRefCount: {component.IsSharedDllRefCount}");

            output.AppendLine(
                $"Permanent: {component.IsPermanent}");

            output.AppendLine(
                $"ODBCDataSource: {component.IsOdbcDataSource}");

            output.AppendLine(
                $"Transitive: {component.IsTransitive}");

            output.AppendLine(
                $"NeverOverwrite: {component.IsNeverOverwrite}");

            output.AppendLine(
                $"64Bit: {component.Is64Bit}");

            output.AppendLine(
                $"DisableRegistryReflection: {component.IsDisableRegistryReflection}");

            output.AppendLine(
                $"UninstallOnSupersedence: {component.IsUninstallOnSupersedence}");

            output.AppendLine(
                $"Shared: {component.IsShared}");

            output.AppendLine(
                $"Unknown Attribute Bits: 0x{component.UnknownAttributeBits:X}");
        }
        else
        {
            output.AppendLine(
                "Attribute Flags: NOT AVAILABLE");
        }

        // KeyPath 기준 리소스 유형 분석
        output.AppendLine();
        output.AppendLine("[KEYPATH ANALYSIS]");

        output.AppendLine(
            $"KeyPath Type: {component.KeyPathType}");

        output.AppendLine(
            $"KeyPath Reason: {component.KeyPathAnalysisReason}");

        output.AppendLine(
            $"KeyPath Reference Status: {component.KeyPathReferenceStatus}");

        output.AppendLine(
            $"KeyPath Reference Reason: {Display(component.KeyPathReferenceReason)}");

        output.AppendLine(
            $"Referenced File Key: {Display(component.ReferencedFileKey)}");

        output.AppendLine(
            $"Referenced File Estimated Path: {Display(component.ReferencedFileEstimatedPath)}");

        // MSI 내부 참조 검증과 실제 파일 존재 여부 구분
        output.AppendLine(
            "Referenced Resource Existence: NOT VERIFIED");

        // Directory 참조 관계 분석
        output.AppendLine();
        output.AppendLine("[DIRECTORY REFERENCE ANALYSIS]");

        output.AppendLine(
            $"Reference Status: {component.DirectoryReferenceStatus}");

        output.AppendLine(
            $"Reference Reason: {component.DirectoryReferenceReason}");

        output.AppendLine(
            $"Hierarchy Path: {Display(component.DirectoryHierarchyPath)}");

        output.AppendLine(
            $"Hierarchy Depth: {component.DirectoryHierarchyDepth?.ToString() ?? "(not resolved)"}");

        // 예상 설치 디렉터리 분석
        output.AppendLine();
        output.AppendLine("[TARGET PATH ANALYSIS]");

        output.AppendLine(
            $"Target Path Status: {component.TargetPathStatus}");

        output.AppendLine(
            $"Estimated Target Path: " +
            $"{(string.IsNullOrEmpty(component.EstimatedTargetPath)
                ? "(not resolved)"
                : component.EstimatedTargetPath)}");

        output.AppendLine(
            $"Runtime Path Verification Required: " +
            $"{component.RuntimePathVerificationRequired}");

        output.AppendLine(
            $"Target Path Reason: {component.TargetPathAnalysisReason}");

        output.AppendLine(
            new string('-', 40));

        output.AppendLine();
    }

    // 빈 문자열 출력 형식 통일
    private static string Display(string value)
    {
        return string.IsNullOrEmpty(value)
            ? "(none)"
            : value;
    }
}
