"""
Fake web resources for the HTTP honeypot.
"""

FAKE_ROUTES = {

    "/": (
        200,
        """
        <html>
        <h1>CyberShield Demo Server</h1>
        </html>
        """
    ),

    "/login": (
        200,
        """
        <html>
        <form>
        Username
        Password
        </form>
        </html>
        """
    ),

    "/admin": (
        403,
        """
        Access Denied
        """
    ),

    "/robots.txt": (
        200,
        """
        User-agent: *
        Disallow: /admin
        """
    )

}


def get_response(route):

    return FAKE_ROUTES.get(

        route,

        (

            404,

            "<h1>404 Not Found</h1>"

        )

    )
