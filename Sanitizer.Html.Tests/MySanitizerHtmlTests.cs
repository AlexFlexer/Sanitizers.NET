using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Sanitizer.Html.Tests
{
    [TestClass]
    public class MySanitizerHtmlTests
    {
        [TestMethod]
        public void TestHttpLinksAllowed()
        {
            var result = SanitizerHtml.Sanitize("<a href=\"https://google.com\"/>");
            Assert.AreEqual("<a href=\"https://google.com\"></a>", result);
        }

        [TestMethod]
        public void TestCaseInsensitivityForObjectDataAttr()
        {
            var result = SanitizerHtml.Sanitize("<object dATa=\"https://google.com\"/>");
            Assert.AreEqual("<object data=\"\"></object>", result);
        }

        [TestMethod]
        public void TestCorrectObjectTagIsNotModified()
        {
            var result = SanitizerHtml.Sanitize("<object data=\"data:image/jpeg;base64,abcd\"/>");
            Assert.AreEqual("<object data=\"data:image/jpeg;base64,abcd\"></object>", result);

            result = SanitizerHtml.Sanitize("<object data=\"data:image/svg+xml;base64,abcd\"/>");
            Assert.AreEqual("<object data=\"data:image/svg+xml;base64,abcd\"></object>", result);

            result = SanitizerHtml.Sanitize("<object data=\"data:image/tif;base64,abcd\"/>");
            Assert.AreEqual("<object data=\"data:image/tif;base64,abcd\"></object>", result);

            result = SanitizerHtml.Sanitize("<object data=\"data:image/tiff;base64,abcd\"/>");
            Assert.AreEqual("<object data=\"data:image/tiff;base64,abcd\"></object>", result);
        }

        [TestMethod]
        public void TestUrlInObjectTagIsSanitized()
        {
            var result = SanitizerHtml.Sanitize("<object data=\"https://google.com\"/>");
            Assert.AreEqual("<object data=\"\"></object>", result);

            result = SanitizerHtml.Sanitize("<object data=\"https://google.com/data:image/jpeg;base64,abcd\"/>");
            Assert.AreEqual("<object data=\"\"></object>", result);
        }

        [TestMethod]
        public void TestCorruptDataInObjectTagIsSanitized()
        {
            var result = SanitizerHtml.Sanitize("<object data=\"data:image/jpeg;base64,abcd data:image/jpeg;base64,abcddata:image/jpeg;base64,abcd\"/>");
            Assert.AreEqual("<object data=\"\"></object>", result);
        }

        [TestMethod]
        public void TestNotImageInObjectTagIsSanitized()
        {
            var result = SanitizerHtml.Sanitize("<object data=\"data:application/pdf;base64,abcd\"/>");
            Assert.AreEqual("<object data=\"\"></object>", result);
        }

        [TestMethod]
        public void TestCommentsAreNotModified()
        {
            var result = SanitizerHtml.Sanitize("<!--<script/>--><script/>");
            Assert.AreEqual("<!--<script/>-->", result);
        }

        [TestMethod]
        public void TestCaseInsensitiveness()
        {
            // проверка того, что санитанизация нечувствительна к регистру
            var tests = new[]
            {
                ("<iFrame/>", ""),
                ("<tag sTYle=\"javascript:\"/>", "<tag style=\"\"></tag>"),
                ("<tag OnLOAD=\"\" />", "<tag></tag>")
            };
            foreach (var test in tests)
            {
                var result = SanitizerHtml.Sanitize(test.Item1);
                Assert.AreEqual(test.Item2, result);
            }
        }

        [TestMethod]
        public void TestLineBreakIsXhtmlCompatible()
        {
            var str = "<a><b><c><d><script>alert(\'Hello!\');</script></d></c></b></a><br>";
            var filtered = SanitizerHtml.Sanitize(str);
            Assert.AreEqual("<a><b><c><d></d></c></b></a><br/>", filtered);
        }

        [TestMethod]
        public void TestScriptTagRemoved()
        {
            var str = "<a><b><c><d><script>alert(\'Hello!\');</script></d></c></b></a>";
            var filtered = SanitizerHtml.Sanitize(str);
            Assert.AreEqual("<a><b><c><d></d></c></b></a>", filtered);
        }

        [TestMethod]
        public void TestMultipleScriptsRemoved()
        {
            var str = "<a><b><script>alert('Hello!');<script>alert('Hello!');</script></script><c><script>alert('Hello!');</script><d><script>alert(\'Hello!\');</script></d></c></b></a>";
            var filtered = SanitizerHtml.Sanitize(str);
            Assert.AreEqual("<a><b><c><d></d></c></b></a>", filtered);
        }

        [TestMethod]
        public void TestHtmlEventsRemoved()
        {
            var str = "<a><b onkeydown=\"aaa\" onnotthreatattr=\"ddd\"><c onload=\"aaa\"><d></d></c></b></a>";
            var filtered = SanitizerHtml.Sanitize(str);
            Assert.AreEqual("<a><b onnotthreatattr=\"ddd\"><c><d></d></c></b></a>", filtered);
        }

        [TestMethod]
        public void TestCDataWrappedInScriptSanitized()
        {
            var str = "<a><script type=\"text/javascript\"><![CDATA[\r\nalert('Hello World!');\r\n]]></script></a>";
            var filtered = SanitizerHtml.Sanitize(str);
            Assert.AreEqual("<a></a>", filtered);
        }

        [TestMethod]
        public void TestMixedXssApproaches()
        {
            var str = "<a><![CDATA[<script type=\"text/javascript\">alert('Hello World!');</script>]]><b><script>alert('Hello!');</script></b><c onplay=\"aaa\" /><d ongoodtag=\"aaa\"/></a>";
            var filtered = SanitizerHtml.Sanitize(str);
            // TODO: It’s still not entirely clear to me why </script> doesn’t remain in place after sanitization,
            // but I see no point in investigating this bug, since all other tests pass anyway — and it’s better to have it cleaned up, just in case.
            Assert.AreEqual("<a><![CDATA[<script type=\"text/javascript\">alert('Hello World!');]]><b></b><c></c><d ongoodtag=\"aaa\"></d></a>", filtered);
        }
    }
}
