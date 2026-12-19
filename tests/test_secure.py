import secrets
import unittest
from unittest.mock import patch
import httpx
from api import secure


class SecureTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.now = 100
        self.url = "http://" + secure.HOST
        self.password = secrets.token_urlsafe(18)
        self.mock = patch.object(secure, "derive",
            side_effect=lambda p, salt: (b"x" if p == self.password else b"y")*32)
        self.mock.start()
        self.addCleanup(self.mock.stop)
        app = secure.build(b"s"*16 + b"x"*32, lambda: self.now)
        self.c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
            base_url=self.url, headers={"origin":self.url}, follow_redirects=False)
        self.addAsyncCleanup(self.c.aclose)

    async def login(self):
        response = await self.c.post("/login", data={"password":self.password})
        self.assertEqual(response.status_code,303)
        self.assertIn("HttpOnly",response.headers["set-cookie"])
        return self.c.cookies[secure.COOKIE]

    async def test_locked(self):
        self.assertEqual((await self.c.get("/")).headers["location"],"/login")
        for path in ["/health","/api/console","/api/training","/docs","/openapi.json",
                     "/review/training/1?pdf=true","/review/stored/1","/api/summary"]:
            self.assertEqual((await self.c.get(path)).status_code,401,path)

    async def test_access(self):
        await self.login()
        self.assertIn("Sign out",(await self.c.get("/")).text)
        self.assertEqual((await self.c.get("/api/training")).status_code,200)
        pdf = await self.c.get("/review/training/1?pdf=true")
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        self.assertEqual(pdf.headers["cache-control"],"no-store")

    async def test_logout(self):
        old = await self.login()
        self.assertEqual((await self.c.post("/logout")).status_code,303)
        self.c.cookies.set(secure.COOKIE,old)
        self.assertEqual((await self.c.get("/docs")).status_code,401)

    async def test_expiry(self):
        await self.login()
        self.now += secure.TTL
        self.assertEqual((await self.c.get("/api/console")).status_code,401)

    async def test_limits(self):
        for code in [401]*5+[429]:
            self.assertEqual((await self.c.post("/login",data={"password":"bad"})).status_code,code)
        self.now += 60
        await self.login()

    async def test_origin_and_host(self):
        for h in [{"origin":"http://localhost:9000"},{"host":"example.org"}]:
            self.assertEqual((await self.c.post("/login", headers=h)).status_code,403)

    async def test_read_only(self):
        await self.login()
        self.assertEqual((await self.c.post("/api/alerts")).status_code,405)
