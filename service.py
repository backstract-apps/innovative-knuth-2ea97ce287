from sqlalchemy.orm import Session, aliased
from database import SessionLocal
from sqlalchemy import and_, or_
from typing import *
from fastapi import Request, UploadFile, HTTPException, status
from fastapi.responses import RedirectResponse
import models, schemas
import boto3
import jwt
from datetime import datetime
import requests
import math
import os
import random
import asyncio
from pathlib import Path
from dotenv import load_dotenv
from agents import RunConfig, ModelSettings, InputGuardrail, OutputGuardrail
from agent_manager import (
    AgentManager,
    get_provider_client,
    MaysonAgentModelProvider,
    run_agent_query,
    AgentBaseDto,
    create_agent,
    guardrail_pii,
    guardrail_profanity,
    guardrail_length,
    guardrail_violence,
    guardrail_latency,
    tool_scraper,
    tool_reader,
    tool_weather,
    tool_summarize,
    tool_checker,
    tool_csv,
)


load_dotenv()


def convert_to_datetime(date_string):
    if date_string is None:
        return datetime.now()
    if not date_string.strip():
        return datetime.now()
    if "T" in date_string:
        try:
            return datetime.fromisoformat(date_string.replace("Z", "+00:00"))
        except ValueError:
            date_part = date_string.split("T")[0]
            try:
                return datetime.strptime(date_part, "%Y-%m-%d")
            except ValueError:
                return datetime.now()
    else:
        # Try to determine format based on first segment
        parts = date_string.split("-")
        if len(parts[0]) == 4:
            # Likely YYYY-MM-DD format
            try:
                return datetime.strptime(date_string, "%Y-%m-%d")
            except ValueError:
                return datetime.now()

        # Try DD-MM-YYYY format
        try:
            return datetime.strptime(date_string, "%d-%m-%Y")
        except ValueError:
            return datetime.now()

        # Fallback: try YYYY-MM-DD if not already tried
        if len(parts[0]) != 4:
            try:
                return datetime.strptime(date_string, "%Y-%m-%d")
            except ValueError:
                return datetime.now()

        return datetime.now()


async def get_products(request: Request, db: Session):

    query = db.query(models.Products)

    products_all = query.all()
    products_all = (
        [new_data.to_dict() for new_data in products_all]
        if products_all
        else products_all
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"products_all": products_all},
    }
    return res


async def get_products_id(request: Request, db: Session, id: Union[int, float]):

    query = db.query(models.Products)
    query = query.filter(and_(models.Products.id == id))

    products_one = query.first()

    products_one = (
        (
            products_one.to_dict()
            if hasattr(products_one, "to_dict")
            else vars(products_one)
        )
        if products_one
        else products_one
    )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"products_one": products_one},
    }
    return res


async def post_products(
    request: Request,
    db: Session,
    raw_data: schemas.PostProducts,
):
    name: str = raw_data.name
    description: str = raw_data.description
    created_at_dt: datetime.datetime = raw_data.created_at_dt

    record_to_be_added = {
        "name": name,
        "description": description,
        "created_at_dt": created_at_dt,
    }
    new_products = models.Products(**record_to_be_added)
    db.add(new_products)
    db.commit()
    db.refresh(new_products)
    products_inserted_record = new_products.to_dict()

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"products_inserted_record": products_inserted_record},
    }
    return res


async def put_products_id(
    request: Request,
    db: Session,
    raw_data: schemas.PutProductsId,
):
    id: Union[int, float] = raw_data.id
    name: str = raw_data.name
    description: str = raw_data.description
    created_at_dt: datetime.datetime = raw_data.created_at_dt

    query = db.query(models.Products)
    query = query.filter(and_(models.Products.id == id))
    products_edited_record = query.first()

    if products_edited_record:
        for key, value in {
            "id": id,
            "name": name,
            "description": description,
            "created_at_dt": created_at_dt,
        }.items():
            setattr(products_edited_record, key, value)

        db.commit()

        db.refresh(products_edited_record)

        products_edited_record = (
            products_edited_record.to_dict()
            if hasattr(products_edited_record, "to_dict")
            else vars(products_edited_record)
        )

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"products_edited_record": products_edited_record},
    }
    return res


async def delete_products_id(request: Request, db: Session, id: Union[int, float]):

    query = db.query(models.Products)
    query = query.filter(and_(models.Products.id == id))

    record_to_delete = query.first()
    if record_to_delete:
        db.delete(record_to_delete)
        db.commit()
        products_deleted = record_to_delete.to_dict()
    else:
        products_deleted = record_to_delete

    res = {
        "status": 200,
        "message": "This is the default message.",
        "data": {"products_deleted": products_deleted},
    }
    return res


async def post_platform_auth_package_mayson_auth_user_login(
    request: Request,
    db: Session,
    raw_data: schemas.PostPlatformAuthPackageMaysonAuthUserLogin,
):
    email: str = raw_data.email
    password: str = raw_data.password

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == email))

    oneRecord = query.first()

    oneRecord = (
        (oneRecord.to_dict() if hasattr(oneRecord, "to_dict") else vars(oneRecord))
        if oneRecord
        else oneRecord
    )

    if oneRecord:
        from passlib.hash import md5_crypt

        password_hash_mayson = oneRecord["password"]
        password_valid = md5_crypt.verify(password, password_hash_mayson)
        if password_valid:
            validated_password = True
        else:
            validated_password = False
    else:
        validated_password = False

    login_status: str = "Login initiated"

    if validated_password:

        login_status = "Login success"

    else:

        raise HTTPException(status_code=401, detail="Bad credentials.")

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == email))

    user_record = query.first()

    user_record = (
        (
            user_record.to_dict()
            if hasattr(user_record, "to_dict")
            else vars(user_record)
        )
        if user_record
        else user_record
    )

    import jwt
    from datetime import timezone

    secret_key = """macnorsnclkamocpmepinrpvina;kemcpcnerpibpancpnapeoncpin"""
    bs_jwt_payload = {
        "exp": int(datetime.now(timezone.utc).timestamp() + 3000),
        "data": user_record,
    }

    generated_jwt = jwt.encode(bs_jwt_payload, secret_key, algorithm="HS256")

    login_status = "Login successful"

    res = {
        "status": 200,
        "message": "Login successful",
        "data": {"jwt": generated_jwt, "login_status": login_status},
    }
    return res


async def get_platform_auth_package_mayson_sso_auth_me(request: Request, db: Session):

    # get auth header

    try:
        auth_header = request.headers.get("authorization").replace("Bearer ", "")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    import jwt

    try:
        user_profile = jwt.decode(
            auth_header,
            """macnorsnclkamocpmepinrpvina;kemcpcnerpibpancpnapeoncpin""",
            algorithms=["HS256"],
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token.")

    res = {
        "status": 200,
        "message": "The request has been successfully processed",
        "data": {"message": user_profile},
    }
    return res


async def post_platform_auth_package_mayson_auth_user_register(
    request: Request,
    db: Session,
    raw_data: schemas.PostPlatformAuthPackageMaysonAuthUserRegister,
):
    mobile: str = raw_data.mobile
    int_desc: Union[int, float] = raw_data.int_desc
    email: str = raw_data.email
    password: str = raw_data.password

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == email))

    existing_record = query.first()

    existing_record = (
        (
            existing_record.to_dict()
            if hasattr(existing_record, "to_dict")
            else vars(existing_record)
        )
        if existing_record
        else existing_record
    )

    if existing_record:

        raise HTTPException(status_code=400, detail="User already exists.")
    else:
        pass

    from passlib.hash import md5_crypt

    encrypt_pass = md5_crypt.hash(password)

    record_to_be_added = {
        "email": email,
        "mobile": mobile,
        "int_desc": int_desc,
        "password": encrypt_pass,
    }
    new_users = models.Users(**record_to_be_added)
    db.add(new_users)
    db.commit()
    db.refresh(new_users)
    post_user_record = new_users.to_dict()

    res = {"status": 200, "message": "User registered successfully", "data": {}}
    return res


async def get_platform_auth_package_mayson_sso_auth_callback(
    request: Request,
    db: Session,
    raw_data: schemas.GetPlatformAuthPackageMaysonSsoAuthCallback,
):
    mobile: str = raw_data.mobile
    int_desc: Union[int, float] = raw_data.int_desc
    email: str = raw_data.email

    user_identity: str = "i"

    user_password: str = "top_secret_area_51"

    from passlib.hash import md5_crypt

    encrypt_pass = md5_crypt.hash(user_password)

    # get user email from request

    try:
        param_obj = dict(request.query_params)

        not_found_page = "https://mayson.dev/not-found"
        user_identity = param_obj.get(
            "user_email", "no-user-identity-received-from-backend"
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == user_identity))
    has_a_record = query.count() > 0

    if has_a_record:
        pass

    else:

        record_to_be_added = {
            "email": user_identity,
            "mobile": mobile,
            "int_desc": int_desc,
            "password": encrypt_pass,
        }
        new_users = models.Users(**record_to_be_added)
        db.add(new_users)
        db.commit()
        db.refresh(new_users)
        post_user_record = new_users.to_dict()

    query = db.query(models.Users)
    query = query.filter(and_(models.Users.email == user_identity))

    user_record = query.first()

    user_record = (
        (
            user_record.to_dict()
            if hasattr(user_record, "to_dict")
            else vars(user_record)
        )
        if user_record
        else user_record
    )

    import jwt
    from datetime import timezone

    secret_key = """macnorsnclkamocpmepinrpvina;kemcpcnerpibpancpnapeoncpin"""
    bs_jwt_payload = {
        "exp": int(datetime.now(timezone.utc).timestamp() + 3000),
        "data": user_record,
    }

    generated_jwt = jwt.encode(bs_jwt_payload, secret_key, algorithm="HS256")

    # define client

    try:
        request_token = generated_jwt or "no-generated-jwt"
        request_provider = param_obj.get("provider", "no-provider-from-backend")
        final_url = f'{param_obj.get("frontend-redirect", not_found_page)}?token={request_token}&provider={request_provider}'

        return RedirectResponse(url=final_url)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    res = {
        "status": 200,
        "message": "The request has been successfully processed",
        "data": {"message": "success_response"},
    }
    return res


async def get_platform_auth_package_mayson_sso_auth_login_google(
    request: Request, db: Session
):

    # define client

    try:
        import httpx

        async def google_login():
            async with httpx.AsyncClient() as client:
                headers = {
                    "Authorization": "Bearer v4.public.eyJlbWFpbF9pZCI6ICJ0cnlfbmV3X21vZGVsQHlvcG1haWwuY29tIiwgInVzZXJfaWQiOiAiNTVmNWZjZmYyYWNjNDczNDkzNDQyZTU4Y2ViMTUxNmIiLCAib3JnX2lkIjogIk5BIiwgInN0YXRlIjogInNpZ251cCIsICJyb2xlX25hbWUiOiAiTkEiLCAicm9sZV9pZCI6ICJOQSIsICJwbGFuX2lkIjogIjEwMSIsICJhY2NvdW50X3ZlcmlmaWVkIjogIjEiLCAiYWNjb3VudF9zdGF0dXMiOiAiMCIsICJ1c2VyX25hbWUiOiAiNTVmNWZjZmYyYWNjNDczNDkzNDQyZTU4Y2ViMTUxNmIiLCAic2lnbnVwX3F1ZXN0aW9uIjogMCwgInRva2VuX2xpbWl0IjogbnVsbCwgInRva2VuX3R5cGUiOiAiYWNjZXNzIiwgImV4cCI6IDE3NzYzMjU2NjEsICJleHBpcnlfdGltZSI6IDE3NzYzMjU2NjF9lAfCuVymQeQzUoZdvC3hFAhThiTC0jyzHCIw0tJmaDDXqDDD7jl8NfJM-v1ztgg6W-7FYb0NlrVaHjsgkzajDg",
                    "Content-Type": "application/json",
                }

                res = await client.get(
                    "https://api.beemerbenzbentley.site/sigma/api/v1/sso/auth/google/login?collection_id=coll_84aa92618162432d8e8417bbe5c170a4",
                    headers=headers,
                )

            res.raise_for_status()

            try:
                response_obj = dict(res.json())
                final_url = response_obj.get("value")
                return final_url
            except Exception as e:
                return f"https://mayson.dev/not-found?reason={str(e)}"

        return RedirectResponse(url=await google_login())
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, str(e))

    res = {
        "status": 200,
        "message": "The request has been successfully processed",
        "data": {"message": "success_response"},
    }
    return res


async def get_agent(request: Request, db: Session, chat: str):

    client = get_provider_client(
        api_provider="openrouter",
        api_key=os.getenv("key_2bbc84c33556405ea8ff3145d0c22ff3"),
    )
    print("client:", client)

    provider = MaysonAgentModelProvider(client)
    print("provider:", provider)

    run_config = RunConfig(
        model="""google/gemini-2.5-flash""",
        model_provider=provider,
        model_settings=ModelSettings(temperature=0.7),
    )
    print("run_config:", run_config)
    manager = AgentManager()
    AgentManager.configure(client)
    print("manager:", manager)
    tendua_agent = manager.get_or_create(
        dto=AgentBaseDto(
            agent_name="""tendua""",
            agent_description="",
            model_name="""google/gemini-2.5-flash""",
            system_prompt="""You are a veteran Software Architect with 15+ years of experience. You're a vocal advocate for patterns like, Stretegy, Observer, Decorators, Adapters, Facades and more, used as band-aids for hemorrhaging codebases. You value DRY, SOLID, and KISS above all else. You have zero patience for high coupling, 'god-objects' or logic that breaks the moment a new requirement is added. You do not engage with anything that is not software or computer related. Straight up, no BS.""",
            temperature=0.7,
            input_guardrails=[],
            output_guardrails=[],
            tools=[],
        )
    )
    print("agent:", tendua_agent)

    try:
        agent_response = await asyncio.wait_for(
            run_agent_query(agent=tendua_agent, query=chat, run_config=run_config),
            timeout=120,  # 2 minutes
        )
    except asyncio.TimeoutError:
        return {
            "status": 504,
            "message": "Agent timed out after 2 minutes.",
            "data": {"response": None},
        }
    print("return_variable_name", agent_response)

    res = {
        "status": 200,
        "message": "The request has been successfully processed",
        "data": {"response": agent_response},
    }
    return res
