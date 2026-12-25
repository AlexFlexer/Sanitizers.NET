using iText.Kernel.Geom;
using iText.Kernel.Pdf;
using iText.Kernel.Pdf.Annot;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Sanitizer.Pdf.Tests
{
    // The tests use files generated with the following utilities:
    // https://github.com/evilfeonix/PDF-HackMe-J5
    // https://github.com/cornerpirate/JS2PDFInjector
    // https://github.com/AnonKryptiQuz/ScriptoX
    //
    // A method to detect script execution involves using submitForm(), as described in this article:
    // https://frostyxsec.medium.com/exploiting-javascript-execution-in-pdfs-how-to-prevent-it-9e30cf3fe3ef
    [TestClass]
    public class SanitizerPdfTests
    {
        [TestMethod]
        public void Sanitize_RemovesOpenAction()
        {
            using (var tempFilesProvider = new TemporaryFilesProvider())
            {
                var input = tempFilesProvider.CreateTempFile(null);
                var output = tempFilesProvider.CreateTempFile(null);

                // Arrange
                using (var writer = new PdfWriter(input))
                using (var pdf = new PdfDocument(writer))
                {
                    var catalog = pdf.GetCatalog();
                    // Add malicious OpenAction
                    var js = new PdfDictionary();
                    js.Put(PdfName.S, PdfName.JavaScript);
                    js.Put(PdfName.JS, new PdfString("app.alert('Hacked');"));
                    catalog.GetPdfObject().Put(PdfName.OpenAction, js);
                }

                // Act
                SanitizerPdf.Sanitize(input, output);

                // Assert
                using (var pdf = new PdfDocument(new PdfReader(output)))
                {
                    Assert.IsFalse(pdf.GetCatalog().GetPdfObject().ContainsKey(PdfName.OpenAction),
                        "OpenAction should be removed");
                }
            }
        }

        [TestMethod]
        public void Sanitize_RemovesAnnotationJavaScript()
        {
            using (var tempFilesProvider = new TemporaryFilesProvider())
            {
                var input = tempFilesProvider.CreateTempFile(null);
                var output = tempFilesProvider.CreateTempFile(null);

                // Arrange
                using (var writer = new PdfWriter(input))
                using (var pdf = new PdfDocument(writer))
                {
                    var page = pdf.AddNewPage();
                    // Create annotation manually
                    var rect = new Rectangle(100, 600, 100, 100);
                    var annot = new PdfTextAnnotation(rect);
                    annot.Put(PdfName.Contents, new PdfString("note"));

                    // Add a JS action
                    var action = new PdfDictionary();
                    action.Put(PdfName.S, PdfName.JavaScript);
                    action.Put(PdfName.JS, new PdfString("app.alert('evil');"));
                    annot.GetPdfObject().Put(PdfName.A, action);

                    page.AddAnnotation(annot);
                }

                // Act
                SanitizerPdf.Sanitize(input, output);

                // Assert
                using (var pdf = new PdfDocument(new PdfReader(output)))
                {
                    var page = pdf.GetPage(1);
                    foreach (var annot in page.GetAnnotations())
                    {
                        Assert.IsNull(annot.GetPdfObject().GetAsDictionary(PdfName.A),
                            "Annotation action should be removed");
                    }
                }
            }
        }

        [TestMethod]
        public void Sanitize_DoesNotRemoveNormalContent()
        {
            using (var tempFilesProvider = new TemporaryFilesProvider())
            {
                var input = tempFilesProvider.CreateTempFile(null);
                var output = tempFilesProvider.CreateTempFile(null);

                // Arrange
                using (var writer = new PdfWriter(input))
                using (var pdf = new PdfDocument(writer))
                {
                    var page = pdf.AddNewPage();
                    var canvas = new iText.Kernel.Pdf.Canvas.PdfCanvas(page);
                    canvas.BeginText()
                          .SetFontAndSize(iText.Kernel.Font.PdfFontFactory.CreateFont(iText.IO.Font.Constants.StandardFonts.HELVETICA), 12)
                          .MoveText(50, 750)
                          .ShowText("Hello Safe PDF")
                          .EndText();
                }

                // Act
                SanitizerPdf.Sanitize(input, output);

                // Assert
                using (var pdf = new PdfDocument(new PdfReader(output)))
                {
                    var text = iText.Kernel.Pdf.Canvas.Parser.PdfTextExtractor.GetTextFromPage(pdf.GetPage(1));
                    Assert.IsTrue(text.Contains("Hello Safe PDF"),
                        "Normal page content should be preserved");
                }
            }
        }

        [TestMethod]
        public void Sanitize_RemovesEmbeddedFiles()
        {
            using (var tempFilesProvider = new TemporaryFilesProvider())
            {
                var input = tempFilesProvider.CreateTempFile(null);
                var output = tempFilesProvider.CreateTempFile(null);

                using (var writer = new PdfWriter(input))
                using (var pdf = new PdfDocument(writer))
                {
                    var catalog = pdf.GetCatalog();
                    var names = new PdfDictionary();
                    var embeddedFiles = new PdfDictionary();
                    names.Put(PdfName.EmbeddedFiles, embeddedFiles);
                    catalog.GetPdfObject().Put(PdfName.Names, names);
                }

                SanitizerPdf.Sanitize(input, output);

                using (var pdf = new PdfDocument(new PdfReader(output)))
                {
                    var names = pdf.GetCatalog().GetPdfObject().GetAsDictionary(PdfName.Names);
                    Assert.IsTrue(names == null || !names.ContainsKey(PdfName.EmbeddedFiles),
                        "EmbeddedFiles should be removed");
                }
            }
        }

        [TestMethod]
        public void Sanitize_RemovesRichMediaAnnotation()
        {
            CreateAndCheckRemoval(PdfName.RichMedia);
        }

        [TestMethod]
        public void Sanitize_RemovesMovieAnnotation()
        {
            CreateAndCheckRemoval(PdfName.Movie);
        }

        [TestMethod]
        public void Sanitize_RemovesSoundAnnotation()
        {
            CreateAndCheckRemoval(PdfName.Sound);
        }

        [TestMethod]
        public void Sanitize_Removes3DAnnotation()
        {
            CreateAndCheckRemoval(PdfName._3D);
        }

        /// <summary>
        /// Utility: Creates a page with a dangerous annotation type and ensures sanitizer removes it.
        /// </summary>
        private void CreateAndCheckRemoval(PdfName subtype)
        {
            using (var tempFilesProvider = new TemporaryFilesProvider())
            {
                var input = tempFilesProvider.CreateTempFile(null);
                var output = tempFilesProvider.CreateTempFile(null);

                using (var writer = new PdfWriter(input))
                using (var pdf = new PdfDocument(writer))
                {
                    var page = pdf.AddNewPage();

                    var annotDict = new PdfDictionary();
                    annotDict.Put(PdfName.Subtype, subtype);
                    var annot = PdfAnnotation.MakeAnnotation(annotDict);
                    page.AddAnnotation(annot);
                }

                SanitizerPdf.Sanitize(input, output);

                using (var pdf = new PdfDocument(new PdfReader(output)))
                {
                    var page = pdf.GetPage(1);
                    foreach (var annot in page.GetAnnotations())
                    {
                        var foundSubtype = annot.GetPdfObject().GetAsName(PdfName.Subtype);
                        Assert.AreNotEqual(subtype, foundSubtype,
                            $"{subtype} annotations should be removed");
                    }
                }
            }
        }
    }
}
