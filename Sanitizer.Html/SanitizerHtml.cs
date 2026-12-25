using HtmlAgilityPack;
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml;

namespace Sanitizer.Html
{
    /// <summary>
    /// A class responsible for stripping scripts and potentially executable code from the content of the document.
    /// </summary>
    public static class SanitizerHtml
    {
        private static readonly IReadOnlyCollection<Func<string, string>> mTreeSanitizers = new List<Func<string, string>>()
        {
            content =>
            {
                var htmlDocument = new HtmlDocument();
                htmlDocument.LoadHtml(content);
                WorkWithWrapper(htmlDocument.DocumentNode, new HtmlDocWrapper());
                using (var strWriter = new StringWriter())
                {
                    htmlDocument.Save(strWriter);
                    return strWriter.ToString()
                        // this specific replacement is made for compatibility with XHTML
                        .Replace("<br>", "<br/>");
                }
            },

            // todo regarding XML support: it should also be covered by tests,
            //  but currently all the tests are failing. Moreover, there’s simply no point in
            //  maintaining XML support, since the HTML parser handles it well enough.
            /*content =>
            {
                var xmlDoc = new XmlDocument() { PreserveWhitespace = true }.BeforeReturn(a => a.LoadXml(content));
                WorkWithWrapper(xmlDoc.DocumentElement, new XmlDocWrapper());
                using (var strWriter = new StringWriter())
                {
                    xmlDoc.Save(strWriter);
                    return strWriter.ToString();
                }
            }*/
        };

        /// <summary>
        /// Cleans the content.
        /// </summary>
        /// <param name="content">the content to be cleaned</param>
        /// <returns>the cleaned version of the content, or the original content if cleaning fails</returns>
        public static string Sanitize(string content)
        {
            foreach (var sanitizer in mTreeSanitizers)
            {
                try
                {
                    return sanitizer(content);
                }
                catch (Exception ex)
                {
#if DEBUG
                    Console.WriteLine(ex);
#endif
                }
            }
            // in case we fail to perform the cleanup (for example, due to invalid document syntax),
            // we simply ignore this; the problematic content will likely trigger an exception later on
            return content;
        }

        private static void WorkWithWrapper<NT>(NT rootNode, IElementsTreeWrapper<NT> wrapper)
        {
            wrapper.TraverseNodes(rootNode, node =>
            {
                if (mForbiddenNodes.Contains(wrapper.GetNodeName(node)))
                {
                    if (wrapper.GetNodeName(node).ToLowerInvariant() == "object")
                        CheckObjectTag(node, wrapper);
                    else
                        wrapper.RemoveNode(node);
                }
                else
                    wrapper.TraverseNodesAttributes(node, attr =>
                    {
                        if (mForbiddenAttributes.Contains(attr))
                            wrapper.RemoveAttribute(node, attr);
                        else
                            wrapper.SetAttributeValue(node, attr, CssAndAttributesCleaner.SanitizeInlineAttribute(wrapper.GetAttributeValue(node, attr)));
                    });

                if (wrapper.GetNodeName(node).Equals("style", StringComparison.CurrentCultureIgnoreCase))
                    wrapper.SetNodeValue(node, CssAndAttributesCleaner.SanitizeCssBlock(wrapper.GetNodeValue(node)));
            });
        }

        private static void CheckObjectTag<NT>(NT node, IElementsTreeWrapper<NT> wrapper)
        {
            // for <object> tags, we support base64-encoded images only
            var dataAttrData = wrapper.GetAttributeValue(node, "data");
            if (!string.IsNullOrWhiteSpace(dataAttrData))
            {
                // remove line breaks beforehand (yes, they are allowed in HTML/XML)
                dataAttrData = dataAttrData.Replace("\r", string.Empty).Replace("\n", string.Empty);

                // TODO: In the future, it might be necessary to support other formats as well; for instance, an SVG could simply be provided as an escaped string—
                //  without even needing to be base64-encoded—like this:
                //  data:image/svg+xml,%3C%3Fxml%20version%3D%221.0%22%20encoding%3D%22utf-8%22%3F%3E%3Csvg%20width%3D%22800px%......
                var correctDataRegex = new Regex("^data:image/(?:jpeg|jpg|png|gif|bmp|webp|svg\\+xml|tiff?|x-icon|heic|heif|avif);base64,[A-Za-z0-9+/=]+$");

                // if the attribute value is not a valid base64 string with a data prefix, we clear the attribute value
                if (!correctDataRegex.IsMatch(dataAttrData))
                {
                    wrapper.SetAttributeValue(node, "data", string.Empty);
                    return;
                }
            }
        }

        private static void TraverseNonGenericCollection<COL, ND>(COL col, Func<COL, int, object> indexAccessor, Action<ND> action) where COL : IEnumerable
        {
            var countBefore = CountItemsInNonGenericCollection(col);
            for (int i = 0; i < countBefore;)
            {
                action((ND)indexAccessor(col, i));
                var itemsCount = CountItemsInNonGenericCollection(col);
                if (countBefore > itemsCount)
                    countBefore = itemsCount;
                else
                    ++i;
            }
        }

        private static int CountItemsInNonGenericCollection(object nonGenericCollection)
        {
            if (nonGenericCollection is ICollection col)
                return col.Count;

            if (nonGenericCollection is IEnumerable enu)
            {
                var count = 0;
                var enumerator = enu.GetEnumerator();
                while (enumerator.MoveNext()) ++count;
                return count;
            }

            throw new Exception($"Unknown collection type: {nonGenericCollection.GetType().FullName}");
        }

        private class HtmlDocWrapper : IElementsTreeWrapper<HtmlNode>
        {
            public string GetAttributeValue(HtmlNode node, string attrName) => node.Attributes[attrName]?.Value;

            public string GetNodeName(HtmlNode node) => node.Name;

            public string GetNodeValue(HtmlNode node) => node.InnerText;

            public void RemoveAttribute(HtmlNode node, string attrName) => node.Attributes.Remove(attrName);

            public void RemoveNode(HtmlNode node) => node.ParentNode?.RemoveChild(node);

            public void SetAttributeValue(HtmlNode node, string attrName, string value)
            {
                var ni = node.Attributes[attrName];
                if (ni != null)
                    ni.Value = value;
            }

            public void SetNodeValue(HtmlNode node, string value) => node.InnerHtml = value;

            public void TraverseNodes(HtmlNode rootNode, Action<HtmlNode> nodeAction)
            {
                TraverseNonGenericCollection<HtmlNodeCollection, HtmlNode>(
                    rootNode.ChildNodes, (collection, index) => collection.ElementAt(index),
                    node =>
                    {
                        nodeAction(node);
                        // check that this node has not been removed from the document
                        if (node.ParentNode != null && node.ChildNodes.Count > 0)
                            TraverseNodes(node, nodeAction);
                    });
            }

            public void TraverseNodesAttributes(HtmlNode node, Action<string> attrAction)
            {
                TraverseNonGenericCollection<HtmlAttributeCollection, HtmlAttribute>(
                    node.Attributes, (collection, index) => collection.ElementAt(index),
                    attr => attrAction(attr.Name));
            }
        }

        private class XmlDocWrapper : IElementsTreeWrapper<XmlNode>
        {
            public string GetAttributeValue(XmlNode node, string attrName) => node.Attributes.GetNamedItem(attrName)?.Value ?? string.Empty;

            public string GetNodeName(XmlNode node) => node.Name;

            public string GetNodeValue(XmlNode node) => node.InnerText;

            public void RemoveAttribute(XmlNode node, string attrName) => node.Attributes.RemoveNamedItem(attrName);

            public void RemoveNode(XmlNode node) => node.ParentNode?.RemoveChild(node);

            public void SetAttributeValue(XmlNode node, string attrName, string value)
            {
                var ni = node.Attributes.GetNamedItem(attrName);
                if (ni != null)
                    ni.Value = value;
            }

            public void SetNodeValue(XmlNode node, string value) => node.InnerText = value;

            public void TraverseNodes(XmlNode rootNode, Action<XmlNode> nodeAction)
            {
                TraverseNonGenericCollection<XmlNodeList, XmlNode>(
                    rootNode.ChildNodes, (collection, index) => collection.Item(index),
                    node =>
                    {
                        nodeAction(node);
                        // check that this node has not been removed from the document
                        if (node.ParentNode != null && node.ChildNodes.Count > 0)
                            TraverseNodes(node, nodeAction);
                    });
            }

            public void TraverseNodesAttributes(XmlNode node, Action<string> attrAction)
            {
                TraverseNonGenericCollection<XmlAttributeCollection, XmlAttribute>(
                    node.Attributes, (collection, index) => collection.Item(index),
                    attr => attrAction(attr.Name));
            }
        }

        // wrapper interface for working with XML and HTML parsers
        private interface IElementsTreeWrapper<N>
        {
            void TraverseNodes(N rootNode, Action<N> nodeAction);
            void TraverseNodesAttributes(N node, Action<string> attrAction);
            void RemoveAttribute(N node, string attrName);
            void RemoveNode(N node);
            string GetNodeName(N node);
            string GetAttributeValue(N node, string attrName);
            void SetAttributeValue(N node, string attrName, string value);
            string GetNodeValue(N node);
            void SetNodeValue(N node, string value);
        }

        private static HashSet<string> CreateCaseIgnoringTrimmedSet(params string[] values) => 
            new HashSet<string>(values.Select(x => x.Trim()), StringComparer.InvariantCultureIgnoreCase);

        private static readonly HashSet<string> mForbiddenNodes = CreateCaseIgnoringTrimmedSet(
            "script",

            // all these tags should not be contained in the documents either
            "frame",
            "frameset",
            "iframe",
            "object",
            "embed",
            "link",
            "base",
            "bgsound",
            "input"
        );

        private static readonly HashSet<string> mForbiddenAttributes = CreateCaseIgnoringTrimmedSet(
            // window events
            "onafterprint",
            "onbeforeprint",
            "onbeforeunload",
            "onerror",
            "onhashchange",
            "onload",
            "onmessage",
            "onoffline",
            "ononline",
            "onpagehide",
            "onpageshow",
            "onpopstate",
            "onresize",
            "onstorage",
            "onunload",

            // form events
            "onblur",
            "onchange",
            "oncontextmenu",
            "onfocus",
            "oninput",
            "oninvalid",
            "onreset",
            "onsearch",
            "onselect",
            "onsubmit",

            // keyboard events
            "onkeydown",
            "onkeypress",
            "onkeyup",

            // mouse events
            "onclick",
            "ondblclick",
            "onmousedown",
            "onmousemove",
            "onmouseout",
            "onmouseover",
            "onmouseup",
            "onmousewheel",
            "onwheel",

            // drag events
            "ondrag",
            "ondragend",
            "ondragenter",
            "ondragleave",
            "ondragover",
            "ondragstart",
            "ondrop",
            "onscroll",

            // clipboard events
            "oncopy",
            "oncut",
            "onpaste",

            // media events
            "onabort",
            "oncanplay",
            "oncanplaythrough",
            "oncuechange",
            "ondurationchange",
            "onemptied",
            "onended",
            "onerror",
            "onloadeddata",
            "onloadedmetadata",
            "onloadstart",
            "onpause",
            "onplay",
            "onplaying",
            "onprogress",
            "onratechange",
            "onseeked",
            "onseeking",
            "onstalled",
            "onsuspend",
            "ontimeupdate",
            "onvolumechange",
            "onwaiting",

            // misc events
            "ontoggle"
        );
    }
}
