using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Sanitizer.Pdf
{
    /// <summary>
    /// Temporary file provider.
    /// </summary>
    public class TemporaryFilesProvider : IDisposable
    {
        private readonly List<string> mFiles = new List<string>();

        /// <summary>
        /// Attempts to obtain a new temporary file, first by looking in the same folder as the specified file;
        /// if that fails, it requests the system to create a temporary file.
        /// </summary>
        /// <param name="directoryCandidate">
        ///     The path to a file or folder where you would ideally like the temporary file to be created.
        /// </param>
        /// <returns>
        ///     The path to the newly created temporary file.
        /// </returns>
        public string CreateTempFile(string directoryCandidate)
        {
            try
            {
                var dirPath = Path.GetDirectoryName(directoryCandidate);
                var randomFilename = Path.Combine(dirPath, Path.GetRandomFileName());
                File.Create(randomFilename).Close();
                mFiles.Add(randomFilename);
                return randomFilename;
            }
            catch
            {
                var newPath = Path.GetTempFileName();
                mFiles.Add(newPath);
                return newPath;
            }
        }

        /// <summary>
        /// Deletes the specified temporary file.
        /// </summary>
        /// <param name="tmpFile">
        ///     The path to the temporary file to be deleted.
        /// </param>
        public void DeleteTempFile(string tmpFile)
        {
            if (mFiles.Remove(tmpFile))
                File.Delete(tmpFile);
        }

        /// <summary>
        /// Deletes all temporary files created by this class.
        /// </summary>
        public void DeleteAllTempFiles()
        {
            foreach (string file in mFiles)
                File.Delete(file);
            mFiles.Clear();
        }

        /// <summary>
        /// Deletes previously created temporary files.
        /// </summary>
        public void Dispose()
        {
            DeleteAllTempFiles();

            GC.SuppressFinalize(this);
        }
    }
}
