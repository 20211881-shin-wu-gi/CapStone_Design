using System.Diagnostics;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace MSIRiskAnalyzer;

public sealed class OllamaClient : IDisposable
{
    // 일반 Windows PC의 로컬 Ollama API만 허용
    private static Uri ResolveChatEndpoint()
    {
        // 환경변수가 없으면 기본 로컬 API 주소 사용
        string? configuredUrl = Environment.GetEnvironmentVariable(
            "MSI_ANALYZER_OLLAMA_URL");

        string url = string.IsNullOrWhiteSpace(configuredUrl)
            ? "http://127.0.0.1:11434/api/chat"
            : configuredUrl.Trim();

        // 로컬 루프백 주소만 허용하여 외부 서버로의 전송 방지
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? endpoint) ||
            endpoint is null ||
            !string.Equals(
                endpoint.Scheme,
                Uri.UriSchemeHttp,
                StringComparison.OrdinalIgnoreCase) ||
            !endpoint.IsLoopback ||
            !string.Equals(
                endpoint.AbsolutePath,
                "/api/chat",
                StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(endpoint.UserInfo) ||
            !string.IsNullOrEmpty(endpoint.Query) ||
            !string.IsNullOrEmpty(endpoint.Fragment))
        {
            throw new ArgumentException(
                "Ollama API는 로컬 루프백 주소의 /api/chat 경로만 사용할 수 있습니다.");
        }

        return endpoint;
    }

    private const int MaxRequestBytes = 256 * 1024;

    private const int MaxResponseBytes = 256 * 1024;

    private readonly HttpClient _httpClient;

    private readonly OllamaClientOptions _options;

    private bool _disposed;

    public OllamaClient(OllamaClientOptions? options = null)
    {
        _options = options ?? new OllamaClientOptions();

        ValidateOptions(_options);

        // 외부 프록시 및 리디렉션 사용 방지
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false
        };

        _httpClient = new HttpClient(handler)
        {
            // 전체 요청 제한 시간은 연결된 취소 토큰으로 관리
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public async Task<OllamaChatResult> GenerateAsync(
        string systemPrompt,
        string userPrompt,
        IEnumerable<string> evidenceReferences,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var stopwatch = Stopwatch.StartNew();

        OllamaChatResult Failure(
            string code,
            string message)
        {
            return new OllamaChatResult
            {
                Success = false,
                Model = _options.Model,
                ErrorCode = code,
                ErrorMessage = message,
                ElapsedSeconds = stopwatch.Elapsed.TotalSeconds
            };
        }

        if (string.IsNullOrWhiteSpace(systemPrompt) ||
            string.IsNullOrWhiteSpace(userPrompt))
        {
            return Failure(
                "InvalidInput",
                "AI 요청 프롬프트가 비어 있습니다.");
        }

        if (Encoding.UTF8.GetByteCount(systemPrompt) >
                MaxRequestBytes ||
            Encoding.UTF8.GetByteCount(userPrompt) >
                MaxRequestBytes)
        {
            return Failure(
                "RequestTooLarge",
                "AI 요청 데이터 크기 제한을 초과했습니다.");
        }

        using var timeoutSource =
            CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);

        timeoutSource.CancelAfter(
            TimeSpan.FromSeconds(_options.TimeoutSeconds));

        var token = timeoutSource.Token;

        try
        {
            token.ThrowIfCancellationRequested();

            // 허용된 증거 식별자 기반 출력 스키마 생성
            var schema = OllamaOutputSchema.Build(
                evidenceReferences);

            // 검증 실험에서 사용한 기본 추론 설정 적용
            var payload = new
            {
                model = _options.Model,
                stream = false,
                think = false,
                format = schema,

                messages = new[]
                {
                    new
                    {
                        role = "system",
                        content = systemPrompt
                    },
                    new
                    {
                        role = "user",
                        content = userPrompt
                    }
                },

                options = new
                {
                    temperature = _options.Temperature,
                    num_ctx = _options.ContextSize,
                    num_predict = _options.MaxOutputTokens,
                    seed = _options.Seed
                },

                keep_alive = _options.KeepAlive
            };

            var requestJson = JsonSerializer.Serialize(payload);

            if (Encoding.UTF8.GetByteCount(requestJson) >
                MaxRequestBytes)
            {
                return Failure(
                    "RequestTooLarge",
                    "직렬화된 AI 요청 크기 제한을 초과했습니다.");
            }

            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                ResolveChatEndpoint());

            request.Content = new StringContent(
                requestJson,
                Encoding.UTF8,
                "application/json");

            // 응답 전체를 무제한으로 메모리에 적재하지 않음
            using var response = await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                token).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return Failure(
                    "HttpError",
                    $"Ollama API 오류: HTTP {(int)response.StatusCode}");
            }

            if (response.Content.Headers.ContentLength
                is long contentLength &&
                contentLength > MaxResponseBytes)
            {
                return Failure(
                    "ResponseTooLarge",
                    "Ollama 응답 크기 제한을 초과했습니다.");
            }

            await using var stream =
                await response.Content.ReadAsStreamAsync(token)
                    .ConfigureAwait(false);

            using var bufferStream = new MemoryStream();

            var buffer = new byte[8192];

            while (true)
            {
                int count = await stream.ReadAsync(
                    buffer.AsMemory(),
                    token).ConfigureAwait(false);

                if (count == 0)
                {
                    break;
                }

                if (bufferStream.Length + count >
                    MaxResponseBytes)
                {
                    return Failure(
                        "ResponseTooLarge",
                        "Ollama 응답 크기 제한을 초과했습니다.");
                }

                bufferStream.Write(buffer, 0, count);
            }

            // Ollama API 응답 외부 구조 파싱
            using var document = JsonDocument.Parse(
                bufferStream.ToArray(),
                new JsonDocumentOptions
                {
                    MaxDepth = 32
                });

            var root = document.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                return Failure(
                    "InvalidResponse",
                    "Ollama API 응답 형식이 올바르지 않습니다.");
            }

            if (!root.TryGetProperty("done", out var done) ||
                done.ValueKind != JsonValueKind.True)
            {
                return Failure(
                    "IncompleteResponse",
                    "LLM 추론이 완료되지 않았습니다.");
            }

            var doneReason = ReadString(root, "done_reason");

            if (!string.Equals(
                doneReason,
                "stop",
                StringComparison.Ordinal))
            {
                return Failure(
                    "AbnormalCompletion",
                    "LLM 응답이 정상적으로 종료되지 않았습니다.");
            }

            var model = ReadString(root, "model");

            if (!string.Equals(
                model,
                _options.Model,
                StringComparison.Ordinal))
            {
                return Failure(
                    "ModelMismatch",
                    "요청 모델과 응답 모델이 일치하지 않습니다.");
            }

            if (!root.TryGetProperty("message", out var message) ||
                message.ValueKind != JsonValueKind.Object)
            {
                return Failure(
                    "MissingMessage",
                    "Ollama 응답 메시지가 존재하지 않습니다.");
            }

            var role = ReadString(message, "role");

            if (!string.Equals(
                role,
                "assistant",
                StringComparison.Ordinal))
            {
                return Failure(
                    "InvalidMessageRole",
                    "Ollama 응답 역할이 올바르지 않습니다.");
            }

            var content = ReadString(message, "content");

            if (string.IsNullOrWhiteSpace(content))
            {
                return Failure(
                    "EmptyContent",
                    "LLM 생성 결과가 비어 있습니다.");
            }

            // 모델 출력이 JSON 객체인지 최소한으로 확인
            // 세부 구조 및 증거 검증은 다음 단계에서 수행
            using var contentDocument = JsonDocument.Parse(
                content,
                new JsonDocumentOptions
                {
                    MaxDepth = 32
                });

            if (contentDocument.RootElement.ValueKind !=
                JsonValueKind.Object)
            {
                return Failure(
                    "InvalidContent",
                    "LLM 생성 결과가 JSON 객체가 아닙니다.");
            }

            var promptTokens = ReadNonNegativeInt(
                root, "prompt_eval_count");

            var outputTokens = ReadNonNegativeInt(
                root, "eval_count");

            var evalDuration = ReadNonNegativeLong(
                root, "eval_duration");

            var tokensPerSecond = evalDuration > 0
                ? outputTokens / (evalDuration / 1_000_000_000.0)
                : 0;

            return new OllamaChatResult
            {
                Success = true,
                Model = model,
                Content = content,
                DoneReason = doneReason,

                ElapsedSeconds =
                    Math.Round(stopwatch.Elapsed.TotalSeconds, 2),

                PromptTokenCount = promptTokens,

                OutputTokenCount = outputTokens,

                TokensPerSecond =
                    Math.Round(tokensPerSecond, 2)
            };
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            return Failure(
                "Cancelled",
                "사용자가 AI 분석을 취소했습니다.");
        }
        catch (OperationCanceledException)
        {
            return Failure(
                "Timeout",
                "AI 분석 응답 제한 시간을 초과했습니다.");
        }
        catch (HttpRequestException)
        {
            return Failure(
                "ConnectionFailed",
                "로컬 Ollama API 연결에 실패했습니다.");
        }
        catch (IOException)
        {
            return Failure(
                "ResponseReadFailed",
                "Ollama 응답을 읽는 중 오류가 발생했습니다.");
        }
        catch (JsonException)
        {
            return Failure(
                "InvalidJson",
                "Ollama JSON 응답을 처리할 수 없습니다.");
        }
        catch (ArgumentException)
        {
            return Failure(
                "InvalidInput",
                "AI 요청 데이터 또는 증거 식별자가 올바르지 않습니다.");
        }
        finally
        {
            stopwatch.Stop();
        }
    }

    private static string ReadString(
        JsonElement element,
        string name)
    {
        return element.TryGetProperty(name, out var value) &&
            value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? ""
            : "";
    }

    private static int ReadNonNegativeInt(
        JsonElement element,
        string name)
    {
        return element.TryGetProperty(name, out var value) &&
            value.ValueKind == JsonValueKind.Number &&
            value.TryGetInt32(out var number) &&
            number >= 0
            ? number
            : 0;
    }

    private static long ReadNonNegativeLong(
        JsonElement element,
        string name)
    {
        return element.TryGetProperty(name, out var value) &&
            value.ValueKind == JsonValueKind.Number &&
            value.TryGetInt64(out var number) &&
            number >= 0
            ? number
            : 0;
    }

    private static void ValidateOptions(
        OllamaClientOptions options)
    {
        // 현재 검증된 모델만 허용
        if (!string.Equals(
            options.Model,
            "qwen3:4b",
            StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "현재 지원하지 않는 Ollama 모델입니다.");
        }

        if (options.TimeoutSeconds is < 1 or > 300 ||
            options.ContextSize is < 1024 or > 8192 ||
            options.MaxOutputTokens is < 128 or > 2048 ||
            options.MaxOutputTokens >= options.ContextSize ||
            !double.IsFinite(options.Temperature) ||
            options.Temperature is < 0 or > 1 ||
            options.Seed < 0 ||
            options.KeepAlive != "5m")
        {
            throw new ArgumentException(
                "Ollama 추론 설정이 허용 범위를 벗어났습니다.");
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        _httpClient.Dispose();
    }
}
