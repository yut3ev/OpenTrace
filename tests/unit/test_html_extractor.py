"""Unit tests for HTML metadata and profile attribute extraction."""

from __future__ import annotations

from opentrace.core.html_extractor import extract_html_metadata


def test_extract_html_opengraph_metadata() -> None:
    """Verify OpenGraph and Twitter Card attribute extraction."""
    sample_html = """
    <!DOCTYPE html>
    <html>
      <head>
        <title>Alice Developer (@alicedev) - Profile</title>
        <meta property="og:title" content="Alice Developer - OpenTrace Profile" />
        <meta property="og:description" content="Senior Cyber Threat Researcher and OSINT enthusiast." />
        <meta property="og:image" content="https://avatars.example.com/u/104928" />
        <meta property="og:url" content="https://community.example.com/users/alicedev" />
        <meta property="og:site_name" content="Community Hub" />
      </head>
      <body>
        <h1>Alice's Public Page</h1>
      </body>
    </html>
    """

    res = extract_html_metadata(sample_html, base_url="https://community.example.com")
    assert res["display_name"] == "Alice Developer"
    assert "Senior Cyber Threat Researcher" in res["bio"]
    assert res["avatar_url"] == "https://avatars.example.com/u/104928"
    assert res["profile_url"] == "https://community.example.com/users/alicedev"
    assert res["site_name"] == "Community Hub"


def test_extract_html_json_ld_fallback() -> None:
    """Verify JSON-LD Person schema fallback extraction."""
    sample_html = """
    <html>
      <head>
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@type": "Person",
          "name": "Dr. Bob Vance",
          "description": "Refrigeration security specialist.",
          "image": "https://vance.example.org/photo.png",
          "url": "https://vance.example.org/about"
        }
        </script>
      </head>
      <body></body>
    </html>
    """
    res = extract_html_metadata(sample_html)
    assert res["display_name"] == "Dr. Bob Vance"
    assert "Refrigeration security" in res["bio"]
    assert res["avatar_url"] == "https://vance.example.org/photo.png"


def test_extract_html_relative_avatar_resolution() -> None:
    """Verify relative image URL resolution against base_url."""
    sample_html = """
    <html>
      <head>
        <meta property="og:image" content="/assets/avatar_small.jpg" />
      </head>
    </html>
    """
    res = extract_html_metadata(sample_html, base_url="https://platform.example.com/user/1")
    assert res["avatar_url"] == "https://platform.example.com/assets/avatar_small.jpg"
