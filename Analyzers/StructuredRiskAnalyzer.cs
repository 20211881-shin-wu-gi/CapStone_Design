namespace MSIRiskAnalyzer;

public static class StructuredRiskAnalyzer
{
    public static AnalysisResult Analyze(
        string filePath,
        string productName,
        string productVersion,
        string actionName,
        int actionType,
        string target)
    {
        return RiskAnalyzer.AnalyzeStructured(
            filePath,
            productName,
            productVersion,
            actionName,
            actionType,
            target);
    }
}
