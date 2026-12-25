# Sanitizers.NET
My personal collection of content sanitizers I used to use across my different projects, now open sourced!

# Usage
Will drop it here as soon as pipeline is set up.

# The sanitizers

### Sanitizer.Html
A library for sanitizing electronic documents by removing JS and CDATA scripts. This library is used in the parsers implemented within this solution.

<details>
<summary>Expand this section to view the full list of security measures applied by this library.</summary>
Features:
<ul>
<li>removal of script tags</li>
<li>removal of event handler attributes (such as `onkeydown`, `onload`, etc.; see the full list here: <a href="https://www.w3schools.com/tags/ref_eventattributes.asp">list of HTML event attributes</a>)</li>
<li>removal of object tags and interactive content, only static base64-encoded images are allowed</li>
<li>sanitization of CDATA sections, as they can also contain scripts</li>
<li>sanitization of styles to remove scripts—specifically, rule values ​​such as `url(javascript:...)`</li>
<li>... and many other features, see the tests and the code</li>
</ul>
</details>

### Sanitizer.Pdf
A library for sanitizing PDF documents by removing scripts and interactive content. It performs a very aggressive cleanup, stripping out
anything that could be used to inject executable code; see the tests for further details.