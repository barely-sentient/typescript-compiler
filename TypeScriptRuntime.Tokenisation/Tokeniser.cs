using System.Globalization;
using System.Text;

namespace TypeScriptRuntime.Tokenisation;

/// <summary>
/// Scanner for TypeScript and JSX source (TR-001). Owns lexical rules only:
/// token kinds, source positions, template/JSX/regex context, and tokenisation
/// errors. Token texts are handed to a <see cref="TokenInterner"/> (TR-002 owns
/// the table); keyword/punctuator/pattern definitions come from a declarative
/// <see cref="TokenRegistry"/> (TR-003); parsing is TR-004.
/// </summary>
public static class Tokeniser
{
    private enum FrameKind { Code, Template, JsxTag, JsxChildren }

    private sealed class Frame
    {
        public required FrameKind Kind { get; init; }
        public bool IsInterpolation { get; init; } // Code frame entered via ${ or JSX { ... }
        public int BraceDepth { get; set; }
        public bool IsClosingTag { get; set; }
        public bool HasTagName { get; set; }
        public int TemplateSegments { get; set; }
    }

    /// <summary>Tokenise <paramref name="source"/> into a token list ending with EndOfFile,
    /// using a fresh <see cref="TokenInterner"/> (IDs start at 0 per call).</summary>
    /// <exception cref="TokenisationException">Illegal character or unterminated literal/JSX, with position.</exception>
    public static IReadOnlyList<Token> Tokenise(string source) =>
        Tokenise(source, TokenRegistry.CreateDefault(), new TokenInterner());

    /// <summary>Tokenise using a caller-supplied <see cref="TokenInterner"/>, so IDs for
    /// identical texts stay stable across tokenisations sharing that interner.</summary>
    /// <exception cref="TokenisationException">Illegal character or unterminated literal/JSX, with position.</exception>
    public static IReadOnlyList<Token> Tokenise(string source, TokenInterner interner) =>
        Tokenise(source, TokenRegistry.CreateDefault(), interner);

    /// <summary>Tokenise into a caller-supplied token buffer (cleared first, then refilled
    /// and returned), so successive tokenisations reuse the same token array (TR-005-B).
    /// Returned tokens are only valid until the buffer is reused.</summary>
    /// <exception cref="TokenisationException">Illegal character or unterminated literal/JSX, with position.</exception>
    public static List<Token> Tokenise(string source, TokenInterner interner, List<Token> buffer)
    {
        Tokenise(source, TokenRegistry.CreateDefault(), interner, buffer);
        return buffer;
    }

    /// <summary>Tokenise driven by the declarative definitions in <paramref name="registry"/>
    /// (TR-003): keyword words, punctuator literals, and registered regex patterns
    /// are all resolved through it, so registering a definition changes tokenisation
    /// without any scanner-code change.</summary>
    /// <exception cref="TokenisationException">Illegal character or unterminated literal/JSX, with position.</exception>
    public static IReadOnlyList<Token> Tokenise(string source, TokenRegistry registry, TokenInterner? interner = null, List<Token>? buffer = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(registry);
        var scanner = new Scanner(source, registry, interner ?? new TokenInterner(), buffer ?? []);
        return scanner.Run();
    }

    private sealed class Scanner
    {
        private readonly string _src;
        private readonly TokenRegistry _registry;
        private readonly TokenInterner _interner;
        private readonly List<Token> _tokens;
        private readonly List<Frame> _stack = [new() { Kind = FrameKind.Code }];
        private int _pos;
        private int _line = 1;
        private int _col = 1;

        public Scanner(string src, TokenRegistry registry, TokenInterner interner)
            : this(src, registry, interner, [])
        {
        }

        public Scanner(string src, TokenRegistry registry, TokenInterner interner, List<Token> buffer)
        {
            _src = src;
            _registry = registry;
            _interner = interner;
            _tokens = buffer;
        }

        private bool Eof => _pos >= _src.Length;
        private char Cur => Eof ? '\0' : _src[_pos];
        private char Peek(int ahead = 1) => _pos + ahead < _src.Length ? _src[_pos + ahead] : '\0';
        private Frame Top => _stack[^1];

        public IReadOnlyList<Token> Run()
        {
            _tokens.Clear(); // supplied-buffer reuse (TR-005-B); no-op for a fresh list
            SkipBomAndHashbang();
            while (!Eof)
            {
                switch (Top.Kind)
                {
                    case FrameKind.Template: ScanTemplateSegment(includeOpeningBacktick: false); break;
                    case FrameKind.JsxTag: ScanJsxTag(); break;
                    case FrameKind.JsxChildren: ScanJsxChildren(); break;
                    default: ScanCode(); break;
                }
            }

            if (_stack.Count > 1)
            {
                var what = Top.Kind switch
                {
                    FrameKind.Template => "unterminated template literal",
                    FrameKind.JsxTag => "unterminated JSX tag",
                    FrameKind.JsxChildren => "unterminated JSX element",
                    _ => "unterminated interpolation",
                };
                throw ErrorAtCurrent($"{what} at end of input");
            }

            int eofId = _interner.Intern(ReadOnlySpan<char>.Empty);
            _tokens.Add(new Token(TokenKind.EndOfFile, _interner.GetText(eofId), eofId, _pos, _line, _col));
            return _tokens;
        }

        private void SkipBomAndHashbang()
        {
            if (!Eof && Cur == '\uFEFF') Advance();
            if (_pos == 0 && Cur == '#' && Peek() == '!') { while (!Eof && Cur != '\n') Advance(); }
        }

        private void ScanCode()
        {
            char c = Cur;
            if (char.IsWhiteSpace(c) || c == '\uFEFF') { Advance(); return; }
            if (c == '/' && (Peek() == '/' || Peek() == '*')) { SkipComment(); return; }

            int start = _pos, line = _line, col = _col;

            // Template literal start.
            if (c == '`')
            {
                Advance();
                _stack.Add(new Frame { Kind = FrameKind.Template });
                ScanTemplateSegment(includeOpeningBacktick: true);
                return;
            }

            // Declarative regex patterns (TR-003), in registration order, win over
            // built-in identifier/literal scanning at this position.
            if (_registry.TryMatchPattern(_src, _pos, out var patternKind, out int patternLength))
            {
                for (int i = 0; i < patternLength; i++) Advance();
                Emit(patternKind, start, line, col);
                return;
            }

            // Private identifier #name (hashbang already handled at offset 0).
            if (c == '#' && (IsIdentifierStartAt(_pos + 1) || (Peek() == '\\' && Peek(2) == 'u')))
            {
                Advance();
                ScanIdentifierTail(atStart: true);
                Emit(TokenKind.Identifier, start, line, col);
                return;
            }

            if (CurrentIsIdentifierStart() || (c == '\\' && Peek() == 'u'))
            {
                ScanIdentifierTail(atStart: true);
                var kind = _registry.TryGetKeyword(_src.AsSpan(start, _pos - start), out var k) ? k : TokenKind.Identifier;
                Emit(kind, start, line, col);
                return;
            }

            if (char.IsDigit(c) || (c == '.' && char.IsDigit(Peek())))
            {
                ScanNumber();
                Emit(TokenKind.NumericLiteral, start, line, col);
                return;
            }

            if (c is '"' or '\'')
            {
                ScanString(c, start, line, col);
                Emit(TokenKind.StringLiteral, start, line, col);
                return;
            }

            if (c == '/' && !PreviousCanEndExpression())
            {
                ScanRegExp(start, line, col);
                Emit(TokenKind.RegularExpressionLiteral, start, line, col);
                return;
            }

            // JSX element start: '<' where an operand is expected and an identifier,
            // '/' (closing handled in children), or '>' (fragment) follows.
            if (c == '<' && IsJsxStart())
            {
                Advance();
                Emit(TokenKind.LessThan, start, line, col);
                _stack.Add(new Frame { Kind = FrameKind.JsxTag });
                return;
            }

            if (ScanPunctuator(start, line, col)) return;

            throw IllegalChar(c, start, line, col);
        }

        private void ScanJsxTag()
        {
            char c = Cur;
            if (char.IsWhiteSpace(c) || c == '\uFEFF') { Advance(); return; }
            if (c == '/' && (Peek() == '/' || Peek() == '*')) { SkipComment(); return; }

            int start = _pos, line = _line, col = _col;

            if (c == '>')
            {
                Advance();
                Emit(TokenKind.GreaterThan, start, line, col);
                bool closing = Top.IsClosingTag;
                _stack.RemoveAt(_stack.Count - 1);
                if (closing)
                {
                    // Pop the matching JsxChildren frame beneath the tag.
                    if (Top.Kind == FrameKind.JsxChildren) _stack.RemoveAt(_stack.Count - 1);
                }
                else
                {
                    _stack.Add(new Frame { Kind = FrameKind.JsxChildren });
                }
                return;
            }

            if (c == '/')
            {
                if (Peek() == '>' && Top.HasTagName)
                {
                    Advance(); Emit(TokenKind.Slash, start, line, col);
                    start = _pos; line = _line; col = _col;
                    Advance(); Emit(TokenKind.GreaterThan, start, line, col);
                    _stack.RemoveAt(_stack.Count - 1); // self-closing: no children frame
                    return;
                }
                if (!Top.HasTagName)
                {
                    Advance();
                    Top.IsClosingTag = true;
                    Emit(TokenKind.Slash, start, line, col);
                    return;
                }
                throw IllegalChar(c, start, line, col);
            }

            if (c == '{')
            {
                Advance();
                Emit(TokenKind.LeftBrace, start, line, col);
                _stack.Add(new Frame { Kind = FrameKind.Code, IsInterpolation = true });
                return;
            }

            if (CurrentIsIdentifierStart())
            {
                // Tag/attribute name: also allows '.', '-', ':' (my-el, foo.bar, xlink:href).
                // Always Identifier here — keywords are valid JSX names (e.g. <type>).
                AdvanceRune();
                while (!Eof && (CurrentIsIdentifierContinue() || Cur is '.' or '-' or ':'))
                {
                    if (Cur is '.' or '-' or ':') Advance(); else AdvanceRune();
                }
                Emit(TokenKind.Identifier, start, line, col);
                Top.HasTagName = true;
                return;
            }

            if (c is '"' or '\'')
            {
                ScanJsxString(c, start, line, col);
                Emit(TokenKind.StringLiteral, start, line, col);
                return;
            }

            if (ScanPunctuator(start, line, col)) return;
            throw IllegalChar(c, start, line, col);
        }

        private void ScanJsxChildren()
        {
            int start = _pos, line = _line, col = _col;
            if (Cur == '<')
            {
                Advance();
                Emit(TokenKind.LessThan, start, line, col);
                _stack.Add(new Frame { Kind = FrameKind.JsxTag });
                return;
            }
            if (Cur == '{')
            {
                Advance();
                Emit(TokenKind.LeftBrace, start, line, col);
                _stack.Add(new Frame { Kind = FrameKind.Code, IsInterpolation = true });
                return;
            }

            // JSX text up to '<' or '{'. Entities (&amp;) stay in the raw text.
            while (!Eof && Cur != '<' && Cur != '{') Advance();
            if (_pos > start) Emit(TokenKind.JsxText, start, line, col);
        }

        private void ScanTemplateSegment(bool includeOpeningBacktick)
        {
            int start = _pos, line = _line, col = _col;
            // Tokens partition the source (skipped whitespace/comments aside):
            // the opening backtick belongs to the first segment, while the '}'
            // ending an interpolation is its own RightBrace token, so resumed
            // segments start after it.
            if (includeOpeningBacktick && start > 0 && _src[start - 1] == '`')
            {
                start--; col--;
            }

            while (!Eof)
            {
                char c = Cur;
                if (c == '\\') { Advance(); if (!Eof) Advance(); continue; }
                if (c == '`')
                {
                    Advance();
                    Emit(TokenKind.TemplateTail, start, line, col);
                    _stack.RemoveAt(_stack.Count - 1);
                    return;
                }
                if (c == '$' && Peek() == '{')
                {
                    Advance(); Advance();
                    Emit(Top.TemplateSegments == 0 ? TokenKind.TemplateHead : TokenKind.TemplateMiddle, start, line, col);
                    Top.TemplateSegments++;
                    _stack.Add(new Frame { Kind = FrameKind.Code, IsInterpolation = true });
                    return;
                }
                Advance();
            }
            throw Error("unterminated template literal", start, line, col);
        }

        private bool ScanPunctuator(int start, int line, int col)
        {
            // Declarative punctuator definitions (TR-003), longest literal first.
            if (!_registry.TryMatchPunctuator(_src.AsSpan(_pos), out var kind, out int length))
                return false;

            // Scanner lookahead rule: '?' followed by '.' then a digit is the
            // conditional '?' + decimal literal, not optional chaining '?.'.
            if (kind == TokenKind.QuestionDot && _pos + length < _src.Length && char.IsDigit(_src[_pos + length]))
            {
                Advance();
                Emit(TokenKind.Question, start, line, col);
                return true;
            }

            for (int i = 0; i < length; i++) Advance();
            if (kind == TokenKind.LeftBrace && Top.IsInterpolation) Top.BraceDepth++;
            HandleRightBrace(kind);
            Emit(kind, start, line, col);
            return true;
        }

        /// <summary>For '}' terminating an interpolation/expression-container Code frame: pop it.</summary>
        private void HandleRightBrace(TokenKind kind)
        {
            if (kind != TokenKind.RightBrace) return;
            if (Top.Kind == FrameKind.Code && Top.IsInterpolation && Top.BraceDepth == 0)
            {
                // Pop now; the '}' token itself is emitted by the caller right after,
                // and a resumed template segment starts after it.
                _stack.RemoveAt(_stack.Count - 1);
            }
            else if (Top.Kind == FrameKind.Code && Top.IsInterpolation && Top.BraceDepth > 0)
            {
                Top.BraceDepth--;
            }
        }

        private void ScanIdentifierTail(bool atStart)
        {
            while (!Eof)
            {
                if (Cur == '\\' && Peek() == 'u')
                {
                    Rune decoded = ParseUnicodeEscape();
                    bool ok = atStart ? IsIdentifierStartRune(decoded) : IsIdentifierContinueRune(decoded);
                    if (!ok) throw ErrorAtCurrent("unicode escape does not denote a valid identifier character");
                    atStart = false;
                    continue;
                }
                if (atStart ? CurrentIsIdentifierStart() : CurrentIsIdentifierContinue())
                {
                    AdvanceRune();
                    atStart = false;
                    continue;
                }
                break;
            }
        }

        private Rune ParseUnicodeEscape()
        {
            int start = _pos, line = _line, col = _col;
            Advance(); // backslash
            if (Eof || Cur != 'u') throw Error("invalid unicode escape in identifier", start, line, col);
            Advance(); // u
            int codePoint = 0;
            if (!Eof && Cur == '{')
            {
                Advance();
                int digits = 0;
                while (!Eof && Uri.IsHexDigit(Cur))
                {
                    codePoint = codePoint * 16 + Uri.FromHex(Cur);
                    if (codePoint > 0x10FFFF) throw Error("unicode escape out of range in identifier", start, line, col);
                    Advance();
                    digits++;
                }
                if (digits == 0 || Eof || Cur != '}') throw Error("invalid unicode escape in identifier", start, line, col);
                Advance();
            }
            else
            {
                for (int i = 0; i < 4; i++)
                {
                    if (Eof || !Uri.IsHexDigit(Cur)) throw Error("invalid unicode escape in identifier", start, line, col);
                    codePoint = codePoint * 16 + Uri.FromHex(Cur);
                    Advance();
                }
            }
            if (!Rune.IsValid(codePoint)) throw Error("unicode escape is not a valid scalar in identifier", start, line, col);
            return new Rune(codePoint);
        }

        private void ScanNumber()
        {
            int start = _pos, line = _line, col = _col;
            bool hasFractionOrExponent = false;

            if (Cur == '0' && Peek() is 'x' or 'X' or 'b' or 'B' or 'o' or 'O')
            {
                char kind = char.ToLowerInvariant(Peek());
                Advance(); Advance();
                Func<char, bool> digit = kind switch
                {
                    'x' => c => Uri.IsHexDigit(c),
                    'b' => c => c is '0' or '1',
                    _ => c => c is >= '0' and <= '7',
                };
                if (Eof || !digit(Cur))
                    throw Error("invalid numeric literal: missing digits after radix prefix", start, line, col);
                ScanDigitRun(digit);
            }
            else if (Cur == '.')
            {
                // ".digits" form; caller verified a digit follows '.'.
                Advance();
                hasFractionOrExponent = true;
                ScanDigitRun(char.IsDigit);
                ScanExponent(start, line, col);
            }
            else
            {
                ScanDigitRun(char.IsDigit);
                if (!Eof && Cur == '.')
                {
                    // DecimalLiteral permits a trailing '.' (1. / 1..toString()).
                    Advance();
                    hasFractionOrExponent = true;
                    if (!Eof && char.IsDigit(Cur)) ScanDigitRun(char.IsDigit);
                }
                if (ScanExponent(start, line, col)) hasFractionOrExponent = true;
            }

            if (!Eof && Cur == 'n')
            {
                if (hasFractionOrExponent)
                    throw Error("invalid bigint literal: suffix 'n' not allowed here", start, line, col);
                Advance(); // bigint suffix
            }

            if (!Eof && (CurrentIsIdentifierStart() || (Cur == '\\' && Peek() == 'u')))
                throw ErrorAtCurrent("identifier cannot immediately follow a numeric literal");
        }

        private bool ScanExponent(int start, int line, int col)
        {
            if (Eof || Cur is not ('e' or 'E')) return false;
            Advance();
            if (!Eof && Cur is '+' or '-') Advance();
            if (Eof || !char.IsDigit(Cur))
                throw Error("invalid numeric literal: missing exponent digits", start, line, col);
            ScanDigitRun(char.IsDigit);
            return true;
        }

        private void ScanDigitRun(Func<char, bool> digit)
        {
            int runStart = _pos, line = _line, col = _col;
            while (!Eof && (digit(Cur) || Cur == '_')) Advance();
            var run = _src.AsSpan(runStart, _pos - runStart);
            if (run.Length > 0 && (run[0] == '_' || run[^1] == '_' || run.IndexOf("__".AsSpan()) >= 0))
                throw Error("invalid numeric separator in numeric literal", runStart, line, col);
        }

        private void ScanString(char quote, int start, int line, int col)
        {
            Advance(); // opening quote
            while (!Eof)
            {
                char c = Cur;
                if (c == quote) { Advance(); return; }
                if (IsLineTerminator(c)) throw Error("unterminated string literal", start, line, col);
                if (c == '\\')
                {
                    int escOffset = _pos, escLine = _line, escCol = _col;
                    Advance();
                    if (Eof) break;
                    char e = Cur;
                    if (e == 'x')
                    {
                        Advance();
                        RequireHexDigits(2, escOffset, escLine, escCol);
                    }
                    else if (e == 'u')
                    {
                        Advance();
                        if (!Eof && Cur == '{')
                        {
                            Advance();
                            int digits = 0;
                            while (!Eof && Uri.IsHexDigit(Cur)) { Advance(); digits++; }
                            if (digits == 0 || Eof || Cur != '}')
                                throw Error("invalid unicode escape in string literal", escOffset, escLine, escCol);
                            Advance();
                        }
                        else RequireHexDigits(4, escOffset, escLine, escCol);
                    }
                    else if (e == '\r')
                    {
                        Advance();
                        if (!Eof && Cur == '\n') Advance(); // CRLF line continuation
                    }
                    else Advance(); // simple escape or line continuation (incl. LS/PS)
                    continue;
                }
                Advance();
            }
            throw Error("unterminated string literal", start, line, col);
        }

        private void RequireHexDigits(int count, int offset, int line, int col)
        {
            for (int i = 0; i < count; i++)
            {
                if (Eof || !Uri.IsHexDigit(Cur))
                    throw Error("invalid escape sequence in string literal", offset, line, col);
                Advance();
            }
        }

        /// <summary>JSX attribute strings have no backslash escapes and may span lines.</summary>
        private void ScanJsxString(char quote, int start, int line, int col)
        {
            Advance(); // opening quote
            while (!Eof)
            {
                if (Cur == quote) { Advance(); return; }
                Advance();
            }
            throw Error("unterminated JSX attribute string literal", start, line, col);
        }

        private void ScanRegExp(int start, int line, int col)
        {
            Advance(); // '/'
            bool inClass = false;
            while (!Eof)
            {
                char c = Cur;
                if (IsLineTerminator(c)) throw Error("unterminated regular expression literal", start, line, col);
                if (c == '\\') { Advance(); if (!Eof) AdvanceRune(); continue; }
                if (c == '[') inClass = true;
                else if (c == ']') inClass = false;
                else if (c == '/' && !inClass)
                {
                    Advance();
                    while (!Eof && CurrentIsIdentifierContinue()) AdvanceRune(); // flags
                    return;
                }
                Advance();
            }
            throw Error("unterminated regular expression literal", start, line, col);
        }

        private void SkipComment()
        {
            if (Peek() == '/')
            {
                while (!Eof && !IsLineTerminator(Cur)) Advance();
            }
            else
            {
                int start = _pos, line = _line, col = _col;
                Advance(); Advance();
                while (!Eof && !(Cur == '*' && Peek() == '/')) Advance();
                if (Eof) throw Error("unterminated block comment", start, line, col);
                Advance(); Advance();
            }
        }

        // --- Scanner heuristics (parser-goal approximations) -------------------
        // A production scanner is driven by the parser's goal (InputElementRegExp,
        // InputElementDiv, JSX…). Without a parser yet (TR-004), these two-token
        // heuristics decide the three context-sensitive lexemes: regex vs '/',
        // JSX '<' vs less-than, and postfix vs prefix '!'/'++'/'--'.
        private bool IsJsxStart()
        {
            if (PreviousCanEndExpression()) return false;
            char next = Peek();
            // TSX rules: '<' + identifier start or fragment '>' in operand position
            // is JSX (hence <T> is JSX; a generic arrow needs <T,> in TSX).
            if (next == '>') return true;
            if (!IsIdentifierStartAt(_pos + 1)) return false;
            return !LooksLikeGenericArrowTypeParameters();
        }

        /// <summary>True for &lt;T,&gt; / &lt;T, U,&gt; source shapes — a generic arrow's type
        /// parameters, not a JSX element (TSX requires the trailing comma).</summary>
        private bool LooksLikeGenericArrowTypeParameters()
        {
            bool sawComma = false, sawWord = false;
            int i = _pos + 1;
            while (i < _src.Length)
            {
                char c = _src[i];
                if (char.IsWhiteSpace(c)) { i++; continue; }
                if (c == ',') { sawComma = true; i++; continue; }
                if (c == '>') return sawComma && sawWord;
                if (char.IsLetter(c) || c is '_' or '$')
                {
                    while (i < _src.Length && (char.IsLetterOrDigit(_src[i]) || _src[i] is '_' or '$')) i++;
                    sawWord = true;
                    continue;
                }
                return false;
            }
            return false;
        }

        private bool PreviousCanEndExpression()
        {
            if (_tokens.Count == 0) return false;
            var last = _tokens[^1].Kind;
            // 'a++'/'a--' (postfix) and TS non-null 'a!' end an operand only when
            // the token before them does; prefix '++a'/'!a' never reach here as
            // last ('a' does), but '++' directly before '/' in '++a / b' is after 'a'.
            if (last is TokenKind.PlusPlus or TokenKind.MinusMinus or TokenKind.Not)
                return _tokens.Count >= 2 && OrdinaryCanEnd(_tokens[^2].Kind);
            return OrdinaryCanEnd(last);
        }

        private static bool OrdinaryCanEnd(TokenKind prev) => prev is
            TokenKind.Identifier or TokenKind.NumericLiteral or TokenKind.StringLiteral or
            TokenKind.TemplateTail or TokenKind.RegularExpressionLiteral or
            TokenKind.KeywordTrue or TokenKind.KeywordFalse or TokenKind.KeywordNull or TokenKind.KeywordThis or
            TokenKind.KeywordSuper or TokenKind.RightParen or TokenKind.RightBracket or
            TokenKind.RightBrace or TokenKind.PlusPlus or TokenKind.MinusMinus;

        private TokenKind? PreviousKind() => _tokens.Count == 0 ? null : _tokens[^1].Kind;

        private bool Matches(string text)
        {
            if (_pos + text.Length > _src.Length) return false;
            for (int i = 0; i < text.Length; i++)
                if (_src[_pos + i] != text[i]) return false;
            return true;
        }

        // IdentifierStart/Continue per ECMAScript (Unicode ID_Start/ID_Continue
        // plus '$', '_', ZWNJ, ZWJ), decoded Rune-wise so supplementary-plane
        // identifiers (surrogate pairs) classify correctly.
        private bool TryDecodeRune(int pos, out Rune rune, out int consumed)
        {
            rune = default;
            consumed = 1;
            if (pos >= _src.Length) return false;
            return Rune.DecodeFromUtf16(_src.AsSpan(pos), out rune, out consumed) == System.Buffers.OperationStatus.Done;
        }

        private bool CurrentIsIdentifierStart() => IsIdentifierStartAt(_pos);
        private bool CurrentIsIdentifierContinue() =>
            TryDecodeRune(_pos, out var r, out _) && IsIdentifierContinueRune(r);

        private bool IsIdentifierStartAt(int pos) =>
            TryDecodeRune(pos, out var r, out _) && IsIdentifierStartRune(r);

        private static bool IsIdentifierStartRune(Rune r) =>
            Rune.IsLetter(r) || r.Value is '_' or '$';

        private static bool IsIdentifierContinueRune(Rune r) =>
            Rune.IsLetterOrDigit(r)
            || Rune.GetUnicodeCategory(r) is UnicodeCategory.NonSpacingMark
                or UnicodeCategory.SpacingCombiningMark
                or UnicodeCategory.DecimalDigitNumber
                or UnicodeCategory.ConnectorPunctuation
            || r.Value is '_' or '$' or 0x200C or 0x200D;

        private void AdvanceRune()
        {
            if (Eof) return;
            TryDecodeRune(_pos, out _, out int consumed);
            for (int i = 0; i < consumed; i++) Advance();
        }

        private static bool IsLineTerminator(char c) => c is '\n' or '\r' or '\u2028' or '\u2029';

        private void Emit(TokenKind kind, int start, int line, int col)
        {
            // Span-interned: repeated texts reuse the canonical string instance,
            // so tokenisation allocates no string per repeat token (TR-005-C).
            int id = _interner.Intern(_src.AsSpan(start, _pos - start));
            _tokens.Add(new Token(kind, _interner.GetText(id), id, start, line, col));
        }

        private void Advance()
        {
            if (Eof) return;
            char c = _src[_pos];
            if (c == '\n' || c is '\u2028' or '\u2029') { _line++; _col = 1; }
            else if (c == '\r' && Peek() != '\n') { _line++; _col = 1; }
            else _col++;
            _pos++;
        }

        private TokenisationException Error(string message, int offset, int line, int col) =>
            new($"Tokenisation error: {message} at line {line}, column {col} (offset {offset}).", offset, line, col);

        private TokenisationException ErrorAtCurrent(string message) => Error(message, _pos, _line, _col);

        private TokenisationException IllegalChar(char c, int offset, int line, int col) =>
            new($"Tokenisation error: illegal character '{Describe(c)}' (U+{(int)c:X4}) at line {line}, column {col} (offset {offset}).",
                offset, line, col);

        private static string Describe(char c) => char.IsControl(c) ? $"<control {(int)c}>" : c.ToString();
    }
}
