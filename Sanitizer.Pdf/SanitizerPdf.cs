using iText.Kernel.Pdf;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Sanitizer.Pdf
{
    /// <summary>
    /// A class that allows for the removal of scripts from PDF files. It is based on the following articles:<br/>
    /// <a href="https://cloudmersive.com/article/Understanding-Embedded-JavaScript-in-PDF-Documents">Understanding Embedded JS in PDF documents</a><br/>
    /// <a href="https://frostyxsec.medium.com/exploiting-javascript-execution-in-pdfs-how-to-prevent-it-9e30cf3fe3ef">Exploiting JS execution and preventing it</a><br/>
    /// </summary>
    public static class SanitizerPdf
    {
        /// <summary>
        /// Removes scripts from a file and saves the result back to the same file.
        /// </summary>
        /// <param name="file">The file whose content will be cleaned, and to which the result will be saved.</param>
        public static void Sanitize(string file)
        {
            // You see, not all PDF processing engines work with a file entirely in memory;
            // some actually lock the file, loading data from it only as needed.
            // To avoid depending on such nuances, we simply create a temporary file here,
            // and then copy its contents into the file from which we read the data.
            using (var tmpFilesProvider = new TemporaryFilesProvider())
            {
                var tmpFile = tmpFilesProvider.CreateTempFile(null);
                Sanitize(file, tmpFile);
                File.Copy(tmpFile, file, overwrite: true);
            }
        }

        /// <summary>
        /// Removes scripts from a file and saves the result to the specified file.
        /// </summary>
        /// <param name="input">The source file whose content will be cleaned.</param>
        /// <param name="output">The destination file where the result will be saved.</param>
        public static void Sanitize(string input, string output)
        {
            if (string.IsNullOrWhiteSpace(input) || string.IsNullOrWhiteSpace(output))
                throw new ArgumentException("Input and output paths must not be empty.");

            using (var reader = new PdfReader(input))
            using (var writer = new PdfWriter(output))
            using (var pdfDoc = new PdfDocument(reader, writer))
            {
                var catalog = pdfDoc.GetCatalog();

                // 1. Remove document open action
                if (catalog.GetPdfObject().ContainsKey(PdfName.OpenAction))
                {
                    catalog.GetPdfObject().Remove(PdfName.OpenAction);
                }

                // 2. Remove document-level JavaScript
                var names = catalog.GetPdfObject().GetAsDictionary(PdfName.Names);
                if (names != null && names.ContainsKey(PdfName.JavaScript))
                {
                    names.Remove(PdfName.JavaScript);
                }

                // 3. Remove embedded files
                if (names != null && names.ContainsKey(PdfName.EmbeddedFiles))
                {
                    names.Remove(PdfName.EmbeddedFiles);
                }

                // 4. Remove rich media content (Flash, 3D, Video, Sound)
                var ocProperties = catalog.GetPdfObject().GetAsDictionary(PdfName.OCProperties);
                if (ocProperties != null)
                {
                    catalog.GetPdfObject().Remove(PdfName.OCProperties);
                }

                // 5. Remove interactive forms (XFA)
                var acroForm = catalog.GetPdfObject().GetAsDictionary(PdfName.AcroForm);
                if (acroForm != null)
                {
                    // remove JavaScript-based calculation / validation
                    acroForm.Remove(PdfName.XFA);
                    acroForm.Remove(PdfName.SigFlags);
                }

                // 6. Process each page
                int numberOfPages = pdfDoc.GetNumberOfPages();
                for (int i = 1; i <= numberOfPages; i++)
                {
                    var page = pdfDoc.GetPage(i);

                    // Remove page-level /AA (additional actions)
                    var pageDict = page.GetPdfObject();
                    if (pageDict.ContainsKey(PdfName.AA))
                    {
                        pageDict.Remove(PdfName.AA);
                    }

                    // Sanitize annotations
                    var annots = page.GetAnnotations();
                    foreach (var annot in annots)
                    {
                        var annotDict = annot.GetPdfObject();

                        // Remove /A (action dictionary) if JavaScript, Launch, or URI
                        var actionDict = annotDict.GetAsDictionary(PdfName.A);
                        if (actionDict != null)
                        {
                            var s = actionDict.GetAsName(PdfName.S);
                            if (PdfName.JavaScript.Equals(s) ||
                                PdfName.Launch.Equals(s) ||
                                PdfName.URI.Equals(s))
                            {
                                annotDict.Remove(PdfName.A);
                            }
                        }

                        // Remove rich media annotations
                        if (annot.GetSubtype().Equals(PdfName.RichMedia) ||
                            annot.GetSubtype().Equals(PdfName.Sound) ||
                            annot.GetSubtype().Equals(PdfName.Movie) ||
                            annot.GetSubtype().Equals(PdfName._3D))
                        {
                            page.GetPdfObject().Remove(PdfName.Annots);
                        }
                    }
                }
            }
        }
    }
}
