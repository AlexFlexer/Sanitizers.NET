// The code below is taken from the repository https://github.com/mganss/HtmlSanitizer;
// consequently, certain copyrights belong to the creator of that repository.
//
// I have extracted the code related to parsing CSS and attributes from the original repository.
// I also migrated the code to use HtmlAgilityPack, as AngleSharp does not handle our
// electronic documents entirely correctly.
//
// The main issue is that it is easier for us to specify which tags are forbidden
// in a document, rather than which ones are allowed—whereas the original
// HtmlSanitizer was designed based on the opposite principle.

using AngleSharp;
using AngleSharp.Css;
using AngleSharp.Css.Dom;
using AngleSharp.Css.Parser;
using AngleSharp.Dom;
using AngleSharp.Html.Dom;
using AngleSharp.Html.Parser;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Sanitizer.Html
{
    /// <summary>
    /// A class designed for cleaning up CSS code and styles.
    /// </summary>
    public static class CssAndAttributesCleaner
    {
        private const string StyleAttributeName = "style";

        // from http://genshi.edgewall.org/
        private static readonly Regex CssUnicodeEscapes = new Regex(@"\\([0-9a-fA-F]{1,6})\s?|\\([^\r\n\f0-9a-fA-F'""{};:()#*])", RegexOptions.Compiled);
        // IE6 <http://heideri.ch/jso/#80>
        private static readonly Regex CssExpression = new Regex(@"[eE\uFF25\uFF45][xX\uFF38\uFF58][pP\uFF30\uFF50][rR\u0280\uFF32\uFF52][eE\uFF25\uFF45][sS\uFF33\uFF53]{2}[iI\u026A\uFF29\uFF49][oO\uFF2F\uFF4F][nN\u0274\uFF2E\uFF4E]", RegexOptions.Compiled);
        private static readonly Regex CssUrl = new Regex(@"[Uu][Rr\u0280][Ll\u029F]\((['""]?)([^'"")]+)(['""]?)", RegexOptions.Compiled);
        private static readonly Regex WhitespaceRegex = new Regex(@"\s*", RegexOptions.Compiled);
        private static readonly Regex SchemeRegex = new Regex(@"^([^\/#]*?)(?:\:|&#0*58|&#x0*3a)", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        private static readonly HtmlParser mDefaultHtmlParser = new HtmlParser(new HtmlParserOptions { IsScripting = true }, BrowsingContext.New(mDefaultConfiguration));
        private static readonly IConfiguration mDefaultConfiguration = Configuration.Default.WithCss(new CssParserOptions
        {
            IsIncludingUnknownDeclarations = true,
            IsIncludingUnknownRules = true,
            IsToleratingInvalidSelectors = true,
        });

        /// <summary>
        /// The default regex for disallowed CSS property values.
        /// </summary>
        private static readonly Regex DefaultDisallowedCssPropertyValue = new Regex(@"[<>]", RegexOptions.Compiled);

        /// <summary>
        /// Allow all custom CSS properties (variables) prefixed with <c>--</c>.
        /// </summary>
        public static readonly bool AllowCssCustomProperties = false;

        /// <summary>
        /// Gets or sets a regex that must not match for legal CSS property values.
        /// </summary>
        /// <value>
        /// The regex.
        /// </value>
        public static readonly Regex DisallowCssPropertyValue = DefaultDisallowedCssPropertyValue;

        /// <summary>
        /// Sanitizes an inline attribute value.
        /// </summary>
        /// <param name="inlineAttrValue">The inline attribute value.</param>
        /// <returns>The inline attribute value, sanitized of malicious content.</returns>
        public static string SanitizeInlineAttribute(string inlineAttrValue)
        {
            inlineAttrValue = DecodeHtmlEntities(DecodeCss(inlineAttrValue)).Replace("\r", string.Empty).Replace("\n", "");
            // The '& Javascript include' is a possible method to execute Javascript and can lead to XSS.
            // (see https://www.owasp.org/index.php/XSS_Filter_Evasion_Cheat_Sheet#.26_JavaScript_includes)
            if (inlineAttrValue.Contains("&{") || ContainsFullwidth(inlineAttrValue) || ContainsHomoglyphs(inlineAttrValue))
                return string.Empty;

            var lcv = inlineAttrValue.ToLowerInvariant();
            if (lcv.Contains("javascript") || lcv.Contains("expression") || lcv.Contains("livescript") || lcv.Contains("vbscript") || lcv.Contains("mocha"))
                return string.Empty;

            return SanitizeCssBlock(SanitizeUrl(null, inlineAttrValue, string.Empty));
        }

        /// <summary>
        /// Cleans the CSS section of a document.
        /// </summary>
        /// <param name="stylesheetContent">The content of the CSS section.</param>
        /// <returns>The CSS section, with malicious content removed.</returns>
        public static string SanitizeCssBlock(string stylesheetContent)
        {
            var realStyletag = $"<style>{stylesheetContent}</style>";
            var parsedResult = mDefaultHtmlParser.ParseDocument(realStyletag);
            SanitizeStyleSheets(parsedResult, string.Empty);
            return parsedResult.QuerySelector("style").InnerHtml;
        }

        private static string DecodeHtmlEntities(string input)
        {
            // Decode hex entities: &#xHH; or &#xHH
            input = Regex.Replace(input, @"&#x([0-9a-fA-F]{2,6});?", match =>
            {
                string hex = match.Groups[1].Value;
                int code = Convert.ToInt32(hex, 16);
                return char.ConvertFromUtf32(code);
            });

            // Decode decimal entities: &#DDD; or &#DDD
            input = Regex.Replace(input, @"&#0*([0-9]{1,7});?", match =>
            {
                string dec = match.Groups[1].Value;
                int code = Convert.ToInt32(dec, 10);
                return char.ConvertFromUtf32(code);
            });

            return input;
        }

        private static bool ContainsFullwidth(string input)
        {
            return input.Any(c =>
                (c >= '\uFF01' && c <= '\uFF60') ||
                (c >= '\uFFE0' && c <= '\uFFE6'));
        }

        private static bool ContainsHomoglyphs(string input)
        {
            return input.Any(c =>
                (char.IsLetter(c) && (c < 0x20 || c > 0x7E) && (c < 'A' || c > 'z' || (c > 'Z' && c < 'a')))
            );
        }

        private static void SanitizeStyleSheets(IHtmlDocument dom, string baseUrl)
        {
            foreach (var styleSheet in dom.StyleSheets.OfType<ICssStyleSheet>())
            {
                var styleTag = styleSheet.OwnerNode;
                var i = 0;

                while (i < styleSheet.Rules.Length)
                {
                    var rule = styleSheet.Rules[i];
                    if (!SanitizeStyleRule(rule, styleTag, baseUrl))
                        styleSheet.RemoveAt(i);
                    else i++;
                }

                styleTag.InnerHtml = styleSheet.ToCss(CssStyleFormatter.Instance).Replace("<", "\\3c ");
            }
        }

        private static bool SanitizeStyleRule(ICssRule rule, IElement styleTag, string baseUrl)
        {
            if (!HtmlSanitizerDefaults.AllowedAtRules.Contains(rule.Type)) return false;

            if (rule is ICssStyleRule styleRule)
            {
                SanitizeStyleDeclaration(styleTag, styleRule.Style, baseUrl);
            }
            else
            {
                if (rule is ICssGroupingRule groupingRule)
                {
                    var i = 0;

                    while (i < groupingRule.Rules.Length)
                    {
                        var childRule = groupingRule.Rules[i];
                        if (!SanitizeStyleRule(childRule, styleTag, baseUrl))
                            groupingRule.RemoveAt(i);
                        else i++;
                    }
                }
                else if (rule is ICssPageRule pageRule)
                {
                    SanitizeStyleDeclaration(styleTag, pageRule.Style, baseUrl);
                }
                else if (rule is ICssKeyframesRule keyFramesRule)
                {
                    foreach (var childRule in keyFramesRule.Rules.OfType<ICssKeyframeRule>().ToList())
                    {
                        if (!SanitizeStyleRule(childRule, styleTag, baseUrl))
                            keyFramesRule.Remove(childRule.KeyText);
                    }
                }
                else if (rule is ICssKeyframeRule keyFrameRule)
                {
                    SanitizeStyleDeclaration(styleTag, keyFrameRule.Style, baseUrl);
                }
            }

            return true;
        }

        private static void SanitizeStyleDeclaration(IElement element, ICssStyleDeclaration styles, string baseUrl)
        {
            var removeStyles = new List<Tuple<ICssProperty, RemoveReason>>();
            var setStyles = new Dictionary<string, string>();

            foreach (var style in styles)
            {
                var key = DecodeCss(style.Name);
                var val = DecodeCss(style.Value);

                if (!IsAllowedCssProperty(key))
                {
                    removeStyles.Add(new Tuple<ICssProperty, RemoveReason>(style, RemoveReason.NotAllowedStyle));
                    continue;
                }

                if (CssExpression.IsMatch(val) || DisallowCssPropertyValue.IsMatch(val))
                {
                    removeStyles.Add(new Tuple<ICssProperty, RemoveReason>(style, RemoveReason.NotAllowedValue));
                    continue;
                }

                val = WhitespaceRegex.Replace(val, string.Empty);

                var urls = CssUrl.Matches(val).Cast<Match>().Select(m => (Match: m, Url: SanitizeUrl(element, m.Groups[2].Value, baseUrl)));

                if (urls.Any())
                {
                    if (urls.Any(u => u.Url == null))
                        removeStyles.Add(new Tuple<ICssProperty, RemoveReason>(style, RemoveReason.NotAllowedUrlValue));
                    else
                    {
                        var sb = new StringBuilder();
                        var ix = 0;

                        foreach (var url in urls)
                        {
                            sb.Append(val, ix, url.Match.Index - ix);
                            sb.Append("url(");
                            sb.Append(url.Match.Groups[1].Value);
                            sb.Append(url.Url);
                            sb.Append(url.Match.Groups[3].Value);
                            ix = url.Match.Index + url.Match.Length;
                        }

                        sb.Append(val, ix, val.Length - ix);

                        var s = sb.ToString();

                        if (s != val)
                        {
                            if (key != style.Name)
                            {
                                removeStyles.Add(new Tuple<ICssProperty, RemoveReason>(style, RemoveReason.NotAllowedUrlValue));
                            }
                            setStyles[key] = s;
                        }
                    }
                }
            }

            foreach (var style in setStyles)
            {
                styles.SetProperty(style.Key, style.Value);
            }

            foreach (var style in removeStyles)
            {
                RemoveStyle(element, styles, style.Item1, style.Item2);
            }
        }

        /// <summary>
        /// Sanitizes a URL.
        /// </summary>
        /// <param name="element">The tag containing the URL being sanitized.</param>
        /// <param name="url">The URL.</param>
        /// <param name="baseUrl">The base URL relative URLs are resolved against (empty or null for no resolution).</param>
        /// <returns>The sanitized URL or <c>null</c> if no safe URL can be created.</returns>
        private static string SanitizeUrl(IElement element, string url, string baseUrl)
        {
            var iri = GetSafeIri(url);

            if (iri != null && !iri.IsAbsolute && !string.IsNullOrEmpty(baseUrl))
            {
                // resolve relative URI
                if (Uri.TryCreate(baseUrl, UriKind.Absolute, out Uri baseUri))
                {
                    try
                    {
                        return new Uri(baseUri, iri.Value).AbsoluteUri;
                    }
                    catch (UriFormatException)
                    {
                        iri = null;
                    }
                }
                else iri = null;
            }

            return url;
        }

        /// <summary>
        /// Tries to create a safe <see cref="Iri"/> object from a string.
        /// </summary>
        /// <param name="url">The URL.</param>
        /// <returns>The <see cref="Iri"/> object or null if no safe <see cref="Iri"/> can be created.</returns>
        private static Iri GetSafeIri(string url)
        {
            url = url.TrimStart();

            var schemeMatch = SchemeRegex.Match(url);

            if (schemeMatch.Success)
            {
                var scheme = schemeMatch.Groups[1].Value;
                return HtmlSanitizerDefaults.AllowedSchemes.Contains(scheme, StringComparer.OrdinalIgnoreCase) ? new Iri(url, scheme) : null;
            }

            return new Iri(url);
        }

        /// <summary>
        /// Verify if the given CSS property name is allowed. By default this will
        /// check if the property is in the <see cref="AllowedCssProperties"/> set,
        /// or if the property is a custom property and <see cref="AllowCssCustomProperties"/> is true.
        /// </summary>
        /// <param name="propertyName">The name of the CSS property.</param>
        /// <returns>True if the property is allowed or not.</returns>
        private static bool IsAllowedCssProperty(string propertyName)
        {
            return HtmlSanitizerDefaults.AllowedCssProperties.Contains(propertyName)
                || AllowCssCustomProperties && propertyName != null && propertyName.StartsWith("--");
        }

        /// <summary>
        /// Removes a style from the document.
        /// </summary>
        /// <param name="tag">Tag the style belongs to.</param>
        /// <param name="styles">Style rule that contains the style to be removed.</param>
        /// <param name="style">Style to be removed.</param>
        /// <param name="reason">Reason for removal.</param>
        private static void RemoveStyle(IElement tag, ICssStyleDeclaration styles, ICssProperty style, RemoveReason reason)
        {
            styles.RemoveProperty(style.Name);
        }

        /// <summary>
        /// Decodes CSS Unicode escapes and removes comments.
        /// </summary>
        /// <param name="css">The CSS string.</param>
        /// <returns>The decoded CSS string.</returns>
        private static string DecodeCss(string css)
        {
            var r = CssUnicodeEscapes.Replace(css, m =>
            {
                if (m.Groups[1].Success)
                    return ((char)int.Parse(m.Groups[1].Value, NumberStyles.HexNumber)).ToString();
                var t = m.Groups[2].Value;
                return t == "\\" ? @"\\" : t;
            });

            return r;
        }

        /// <summary>
        /// List of reasons why something was identified to get removed from the HTML.
        /// </summary>
        public enum RemoveReason
        {
            /// <summary>
            /// Tag is not allowed.
            /// </summary>
            NotAllowedTag,
            /// <summary>
            /// Attribute is not allowed.
            /// </summary>
            NotAllowedAttribute,
            /// <summary>
            /// Style is not allowed.
            /// </summary>
            NotAllowedStyle,
            /// <summary>
            /// Value is a non-allowed or harmful URL.
            /// </summary>
            NotAllowedUrlValue,
            /// <summary>
            /// Value is not allowed or harmful.
            /// </summary>
            NotAllowedValue,
            /// <summary>
            /// CSS class is not allowed.
            /// </summary>
            NotAllowedCssClass,
            /// <summary>
            /// The class attribute is empty.
            /// </summary>
            ClassAttributeEmpty,
            /// <summary>
            /// The style attribute is empty.
            /// </summary>
            StyleAttributeEmpty,
        }

        /// <summary>
        /// Represents an Internationalized Resource Identifier.
        /// </summary>
        /// <remarks>
        /// Initializes a new instance of the <see cref="Iri"/> class.
        /// </remarks>
        public class Iri
        {
            /// <summary>
            /// 
            /// </summary>
            /// <param name="value">The value.</param>
            /// <param name="scheme">The scheme.</param>
            public Iri(string value, string scheme = null)
            {
                Value = value; 
                Scheme = scheme;
            }

            /// <summary>
            /// Gets or sets the value of the IRI.
            /// </summary>
            /// <value>
            /// The value of the IRI.
            /// </value>
            public string Value { get; private set; }

            /// <summary>
            /// Gets a value indicating whether the IRI is absolute.
            /// </summary>
            /// <value>
            ///   <c>true</c> if the IRI is absolute; otherwise, <c>false</c>.
            /// </value>
            public bool IsAbsolute => !string.IsNullOrEmpty(Scheme);

            /// <summary>
            /// Gets or sets the scheme of the IRI, e.g. "https".
            /// </summary>
            /// <value>
            /// The scheme of the IRI.
            /// </value>
            public string Scheme { get; private set; }
        }
    }
}
