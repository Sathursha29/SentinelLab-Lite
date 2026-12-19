"""Local case review and PDF export. No changes to V2 or the SQLite files."""
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor
from reportlab.lib.utils import simpleSplit

from api.main import database
from api.studio import app as studio, training
from database.alerts import RULE

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1","localhost"])
Mode = Literal["training","stored"]
Status = Literal["open","investigating","resolved"]


def utc(stamp):
    t = datetime.fromisoformat(stamp)
    if not t.tzinfo:
        raise ValueError("Missing timezone")
    return t.astimezone(timezone.utc)


def investigate(mode, number, state=None):
    successes = None
    invalid = 0
    if mode == "training":
        row = next((r for r in training()["cases"] if r[0] == number), None)
        if not row:
            raise HTTPException(404,"Unknown training case")
        _, first,last,peak,total,severity,status = row
        status = state or status
    else:
        if state is not None:
            raise HTTPException(400,"Stored status comes from the database")
        with database("sentinel.db") as db:
            row = db.execute("""SELECT first_utc,last_utc,peak,event_count,severity,status,
                hostname,source_ip FROM alerts WHERE id=? AND alert_type=?""",(number,RULE)).fetchone()
            if not row:
                raise HTTPException(404,"Unknown stored case")
            first,last,peak,total,severity,status,host,ip = row
            begin,end = utc(first),utc(last)+timedelta(minutes=15)
            successes = 0
            for (stamp,) in db.execute("""SELECT timestamp FROM events WHERE hostname=?
                    AND source_ip=? AND service IN ('sshd','sshd-session')
                    AND event_type='successful_login'""",(host,ip)):
                try:
                    successes += begin <= utc(stamp) <= end
                except (ValueError,TypeError,OverflowError):
                    invalid += 1
    if severity not in ("high","medium","low","critical") or status not in ("open","investigating","resolved"):
        raise HTTPException(409,"Unexpected case label")
    return dict(mode=mode, id=number, first=utc(first).isoformat(), last=utc(last).isoformat(),
                peak=int(peak), total=int(total), severity=severity, status=status,
                success_records=successes, invalid_times=invalid)


def render_pdf(case):
    buf=BytesIO()
    pdf=canvas.Canvas(buf,pagesize=A4)
    w,h=A4
    demo=case["mode"]=="training"
    tag="TRAINING  /  SYNTHETIC" if demo else "STORED  /  LOCAL"
    ref=("DEMO" if demo else "SSH")+"-%04d"%case["id"]
    pdf.setTitle("SentinelLab | "+ref+" | "+tag)
    pdf.setAuthor("SentinelLab Lite")
    navy="#101e32"; muted="#445b70"; teal="#006e64"; white="#ffffff"
    def box(x,y,width,height,color):
        pdf.setFillColor(HexColor(color));pdf.rect(x,h-y-height,width,height,stroke=0,fill=1)
    def label(x,y,value,size=11,color=navy,bold=False,right=False):
        pdf.setFillColor(HexColor(color))
        pdf.setFont("Helvetica-Bold" if bold else "Helvetica",size)
        (pdf.drawRightString if right else pdf.drawString)(x,h-y,str(value))
    def para(y,msg):
        for line in simpleSplit(msg,"Helvetica",11,w-88):
            label(44,y,line,11,muted)
            y+=16
    box(0,0,w,126,navy)
    box(0,0,7,126,"#52dec5")
    label(44,34,"SentinelLab   /   LITE",12,"#76ead3",True)
    label(w-44,34,tag,10,"#ffcf75" if demo else white,True,True)
    label(44,79,"SSH incident review",26,white,True)
    label(44,103,"Repeated authentication failures",12,"#c6d6eb")
    label(w-44,104,ref,12,white,True,True)
    label(44,155,"CASE SNAPSHOT",10,teal,True)
    label(w-44,155,"Generated "+datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC"),9,muted,False,True)
    box(44,170,w-88,67,"#eef4f8")
    for i,(name,value) in enumerate([("Severity",case["severity"].title()),("Status",case["status"].title()),("Failure records",case["total"]),("5 min peak",case["peak"])]):
        x=56+126*i
        label(x,192,name,10,muted);label(x,218,value,14,navy,True)
    label(44,273,"01    Detection window",15,navy,True)
    for i,key in enumerate(["first","last"]):
        label(44+i*254,299,("First" if not i else "Last")+" failure",10,muted)
        label(44+i*254,320,utc(case[key]).strftime("%d %b %Y, %H:%M:%S UTC"),11,teal,True)
    para(348,"The rule flags five or more failed SSH logins from one source to one host in a rolling five-minute window. A peak of ten or more sets the high severity label.")
    label(44,402,"02    Evidence and limits",15,navy,True)
    if demo:
        para(429,"This exercise uses generated SSH failure records. The status reflects the selection in the training tab at export time. No real incident or successful login assessment is implied.")
    else:
        para(429,f"Stored successful SSH login records for this host and source from the first failure through 15 minutes after the last failure: {case['success_records']}. Records with unusable timestamps: {case['invalid_times']}.")
    para(490,"A shared source address can represent multiple users. A missing log entry cannot rule out access. The alert alone does not establish compromise.")
    label(44,550,"03    Analyst checklist",15,navy,True)
    for i,step in enumerate(["Verify whether the sign-in attempts were expected.",
        "Review successful logins and associated account activity.",
        "Document the decision and supporting evidence before closing the case."]):
        label(44,581+i*28,str(i+1).zfill(2),10,teal,True)
        label(70,581+i*28,step,11,muted)
    box(44,675,w-88,63,"#fff3dc" if demo else "#e8f7f4")
    label(58,699,"Training copy only" if demo else "Redacted case summary",11,navy,True)
    label(58,719,"Hostnames, account names, IP addresses and raw messages are omitted.",10,muted)
    box(44,779,w-88,1,"#cedeeb")
    label(44,802,tag+"     /     "+ref,9,muted,True)
    label(w-44,802,"1 / 1",9,muted,False,True)
    pdf.showPage();pdf.save()
    return buf.getvalue()


@app.get("/")
def home():
    return FileResponse(Path(__file__).resolve().parents[1]/"dashboard"/"review.html",
        headers={"Cache-Control":"no-store","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"})


@app.get("/review/{mode}/{number}")
def review(mode:Mode,number:int,state:Status|None=None,pdf:bool=False):
    if not 0<number<2**63:
        raise HTTPException(404,"Unknown ID")
    case=investigate(mode,number,state)
    if not pdf:
        from fastapi.responses import JSONResponse
        return JSONResponse(case,headers={"Cache-Control":"no-store"})
    return Response(render_pdf(case),media_type="application/pdf",
        headers={"Content-Disposition":f'attachment; filename="SentinelLab-{mode}-{number}.pdf"',
                 "Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})


app.mount("/",studio)
