import azure.functions as func
import logging
import json
import os
import secrets
import re
from datetime import datetime, timedelta
from azure.cosmos import CosmosClient, exceptions
from azure.communication.email import EmailClient
from azure.communication.sms import SmsClient
import requests

app = func.FunctionApp()

cosmos_endpoint = os.environ.get("COSMOS_DB_ENDPOINT")
cosmos_key = os.environ.get("COSMOS_DB_KEY")
database_name = os.environ.get("COSMOS_DB_DATABASE")
container_name = os.environ.get("COSMOS_DB_CONTAINER")

group_endpoint_url = os.environ.get("GROUP_ENDPOINT_URL")
communication_services_connection_string = os.environ.get("COMMUNICATION_SERVICES_CONNECTION_STRING")
sender_email_address = os.environ.get("SENDER_EMAIL_ADDRESS")
sender_phone_number = os.environ.get("SENDER_PHONE_NUMBER")

# Feature flag: Enable/Disable SMS verification
# Set to "Y" to enable SMS, "N" to disable (email only)
enable_sms_verification = os.environ.get("ENABLE_SMS_VERIFICATION", "N").upper()

cosmos_client = None
database = None
container = None
email_client = None
sms_client = None

try:
    if not all([cosmos_endpoint, cosmos_key, database_name, container_name]):
        raise ValueError("Missing required Cosmos DB configuration")
    cosmos_client = CosmosClient(cosmos_endpoint, cosmos_key)
    database = cosmos_client.get_database_client(database_name)
    container = database.get_container_client(container_name)
    logging.info("Cosmos DB client initialized successfully")
except Exception as e:
    logging.error(f"Failed to initialize Cosmos DB client: {str(e)}")
    container = None

try:
    if not communication_services_connection_string:
        raise ValueError("Missing Communication Services connection string")
    email_client = EmailClient.from_connection_string(communication_services_connection_string)
    
    # Only initialize SMS client if SMS verification is enabled
    if enable_sms_verification == "Y":
        sms_client = SmsClient.from_connection_string(communication_services_connection_string)
        logging.info("Azure Communication Services clients initialized successfully (Email + SMS)")
    else:
        sms_client = None
        logging.info("Azure Communication Services email client initialized successfully (SMS disabled)")
except Exception as e:
    logging.error(f"Failed to initialize Communication Services clients: {str(e)}")
    email_client = None
    sms_client = None


def generate_otp():
    """Generate a cryptographically secure random 6-digit OTP"""
    return str(secrets.randbelow(900000) + 100000)


def validate_session_id(session_id):
    """Validate session ID format"""
    if not session_id or len(session_id) > 100:
        return False
    return re.match(r'^[a-zA-Z0-9_-]+$', session_id) is not None


def validate_mobile_number(mobile_no):
    """Validate mobile number format"""
    if not mobile_no or len(mobile_no) < 10 or len(mobile_no) > 15:
        return False
    return re.match(r'^[\+\d\-\s()]+$', mobile_no) is not None


def is_valid_email(email):
    """Validate email format"""
    if not email:
        return False
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None


def mask_email(email):
    """Mask email for secure logging"""
    if not email or '@' not in email:
        return '***@***'
    local, domain = email.split('@', 1)
    if len(local) > 2:
        masked_local = local[0] + '***' + local[-1]
    else:
        masked_local = '***'
    return f"{masked_local}@{domain}"


def get_customer_details(mobile_no):
    """Fetch customer details from group endpoint"""
    try:
        payload = {"mobileNo": mobile_no}
        response = requests.post(group_endpoint_url, json=payload, timeout=30)
        response.raise_for_status()
        customer_data = response.json()
        
        required_fields = ["cin", "emailId", "mobileNo", "name"]
        missing_fields = [field for field in required_fields if not customer_data.get(field)]
        
        if missing_fields:
            raise ValueError(f"Customer details missing required fields: {', '.join(missing_fields)}")
        
        return customer_data
    except requests.exceptions.RequestException as e:
        logging.error(f"Failed to fetch customer details: {str(e)}")
        raise


def send_email(email_id, otp):
    """Send email OTP using Azure Communication Services"""
    if email_client is None:
        logging.error("Email client is not initialized")
        return {"success": False, "message": "Email service not configured"}
    
    if not sender_email_address:
        logging.error("Sender email address not configured")
        return {"success": False, "message": "Sender email not configured"}
    
    if not is_valid_email(email_id):
        logging.error(f"Invalid email format: {mask_email(email_id)}")
        return {"success": False, "message": "Invalid email address format"}
    
    try:
        message = {
            "senderAddress": sender_email_address,
            "recipients": {
                "to": [{"address": email_id}]
            },
            "content": {
                "subject": "Your OTP Verification Code",
                "plainText": f"Your OTP verification code is: {otp}\n\nThis code is valid for 5 minutes.\n\nIf you did not request this code, please ignore this email.",
                "html": f"""
                    <html>
                        <body>
                            <h2>OTP Verification</h2>
                            <p>Your OTP verification code is:</p>
                            <h1 style="color: #4CAF50; font-size: 32px; letter-spacing: 5px;">{otp}</h1>
                            <p>This code is valid for <strong>5 minutes</strong>.</p>
                            <p>If you did not request this code, please ignore this email.</p>
                        </body>
                    </html>
                """
            }
        }
        
        poller = email_client.begin_send(message)
        result = poller.result()
        
        logging.info(f"Email sent successfully. Message ID: {result['id']}")
        return {"success": True, "message": "Email sent successfully"}
        
    except Exception as e:
        logging.error(f"Failed to send email: {str(e)}")
        return {"success": False, "message": str(e)}


def send_sms(mobile_no, otp):
    """Send SMS OTP using Azure Communication Services"""
    if sms_client is None:
        logging.error("SMS client is not initialized")
        return {"success": False, "message": "SMS service not configured"}
    
    if not sender_phone_number:
        logging.error("Sender phone number not configured")
        return {"success": False, "message": "Sender phone not configured"}
    
    try:
        message_content = f"Your OTP verification code is: {otp}. This code is valid for 5 minutes."
        
        sms_responses = sms_client.send(
            from_=sender_phone_number,
            to=[mobile_no],
            message=message_content,
            enable_delivery_report=True
        )
        
        for sms_response in sms_responses:
            if sms_response.successful:
                logging.info(f"SMS sent successfully. Message ID: {sms_response.message_id}")
                return {"success": True, "message": "SMS sent successfully"}
            else:
                logging.error(f"SMS failed: {sms_response.error_message}")
                return {"success": False, "message": sms_response.error_message}
        
        return {"success": False, "message": "Failed to send SMS"}
        
    except Exception as e:
        logging.error(f"Failed to send SMS: {str(e)}")
        return {"success": False, "message": str(e)}


def get_session_from_db(session_id):
    """Retrieve session from Cosmos DB by session_id"""
    if container is None:
        raise Exception("Cosmos DB container is not initialized")
    
    try:
        query = f"SELECT * FROM c WHERE c.session_id = @session_id"
        parameters = [{"name": "@session_id", "value": session_id}]
        
        items = list(container.query_items(
            query=query,
            parameters=parameters,
            enable_cross_partition_query=True
        ))
        
        if items:
            return items[0]
        return None
    except exceptions.CosmosHttpResponseError as e:
        logging.error(f"Failed to query Cosmos DB: {str(e)}")
        raise


def create_session_record(session_id, customer_details):
    """Create a new session record in Cosmos DB"""
    if container is None:
        raise Exception("Cosmos DB container is not initialized")
    
    try:
        email_otp = generate_otp()
        sms_otp = generate_otp()
        
        record = {
            "id": session_id,
            "session_id": session_id,
            "email_id": customer_details.get("emailId", ""),
            "mobile_no": customer_details.get("mobileNo", ""),
            "cin": customer_details.get("cin", ""),
            "name": customer_details.get("name", ""),
            "email_otp": email_otp,
            "sms_otp": sms_otp,
            "e_verify": "N",
            "s_verify": "N",
            "timestamp": datetime.utcnow().isoformat()
        }
        
        container.create_item(body=record)
        return record
    except exceptions.CosmosHttpResponseError as e:
        logging.error(f"Failed to create item in Cosmos DB: {str(e)}")
        raise


def update_session_record(session_id, updates):
    """Update an existing session record in Cosmos DB"""
    if container is None:
        raise Exception("Cosmos DB container is not initialized")
    
    try:
        existing_record = get_session_from_db(session_id)
        if not existing_record:
            raise Exception("Session record not found")
        
        for key, value in updates.items():
            existing_record[key] = value
        
        container.replace_item(
            item=existing_record["id"],
            body=existing_record
        )
        return existing_record
    except exceptions.CosmosHttpResponseError as e:
        logging.error(f"Failed to update item in Cosmos DB: {str(e)}")
        raise


def is_within_time_window(timestamp_str, minutes=5):
    """Check if timestamp is within specified minutes from current time"""
    try:
        timestamp = datetime.fromisoformat(timestamp_str)
        current_time = datetime.utcnow()
        time_difference = current_time - timestamp
        return time_difference <= timedelta(minutes=minutes)
    except Exception as e:
        logging.error(f"Error parsing timestamp: {str(e)}")
        return False


@app.route(route="initiate", methods=["POST"], auth_level=func.AuthLevel.FUNCTION)
def initiate(req: func.HttpRequest) -> func.HttpResponse:
    logging.info('Processing initiate request')
    
    try:
        req_body = req.get_json()
        session_id = req_body.get('sessionId')
        mobile_no = req_body.get('mobileNo')
        
        if not session_id or not mobile_no:
            return func.HttpResponse(
                json.dumps({
                    "status": "error",
                    "message": "sessionId and mobileNo are required"
                }),
                status_code=400,
                mimetype="application/json"
            )
        
        if not validate_session_id(session_id):
            return func.HttpResponse(
                json.dumps({
                    "status": "error",
                    "message": "Invalid sessionId format. Only alphanumeric characters, hyphens, and underscores allowed"
                }),
                status_code=400,
                mimetype="application/json"
            )
        
        if not validate_mobile_number(mobile_no):
            return func.HttpResponse(
                json.dumps({
                    "status": "error",
                    "message": "Invalid mobileNo format"
                }),
                status_code=400,
                mimetype="application/json"
            )
        
        masked_mobile = mobile_no[:2] + "****" + mobile_no[-2:] if len(mobile_no) > 4 else "****"
        logging.info(f"Processing request for sessionId: {session_id}, mobileNo: {masked_mobile}")
        
        existing_record = get_session_from_db(session_id)
        
        if not existing_record:
            logging.info("No existing record found. Creating new session.")
            
            try:
                customer_details = get_customer_details(mobile_no)
                masked_email = mask_email(customer_details.get('emailId', ''))
                logging.info(f"Customer details fetched for email: {masked_email}, cin: {customer_details.get('cin', 'N/A')}")
            except Exception as e:
                logging.error(f"Failed to fetch customer details: {str(e)}")
                return func.HttpResponse(
                    json.dumps({
                        "status": "error",
                        "message": f"Failed to fetch customer details: {str(e)}"
                    }),
                    status_code=500,
                    mimetype="application/json"
                )
            
            try:
                new_record = create_session_record(session_id, customer_details)
                logging.info(f"New session record created for session: {session_id}")
            except Exception as e:
                logging.error(f"Failed to create session record: {str(e)}")
                return func.HttpResponse(
                    json.dumps({
                        "status": "error",
                        "message": f"Failed to create session record: {str(e)}"
                    }),
                    status_code=500,
                    mimetype="application/json"
                )
            
            email_result = send_email(new_record["email_id"], new_record["email_otp"])
            
            if email_result["success"]:
                logging.info("Email sent successfully")
                try:
                    update_session_record(session_id, {"e_verify": "Y"})
                    logging.info("e_verify updated to Y")
                except Exception as e:
                    logging.error(f"Failed to update e_verify after email sent: {str(e)}")
                
                return func.HttpResponse(
                    json.dumps({
                        "notificationType": "email",
                        "status": "success"
                    }),
                    status_code=200,
                    mimetype="application/json"
                )
            else:
                logging.error(f"Email sending failed: {email_result['message']}")
                return func.HttpResponse(
                    json.dumps({
                        "notificationType": "email",
                        "status": "error",
                        "message": email_result["message"]
                    }),
                    status_code=500,
                    mimetype="application/json"
                )
        
        else:
            logging.info(f"Existing record found for session: {session_id}, e_verify: {existing_record.get('e_verify')}, s_verify: {existing_record.get('s_verify')}")
            
            if not is_within_time_window(existing_record["timestamp"], 5):
                return func.HttpResponse(
                    json.dumps({
                        "status": "error",
                        "message": "Session has expired (more than 5 minutes old)"
                    }),
                    status_code=400,
                    mimetype="application/json"
                )
            
            if existing_record["e_verify"] == "N":
                logging.info("e_verify is N. Sending email OTP.")
                
                email_result = send_email(existing_record["email_id"], existing_record["email_otp"])
                
                if email_result["success"]:
                    logging.info("Email sent successfully")
                    try:
                        update_session_record(session_id, {"e_verify": "Y"})
                        logging.info("e_verify updated to Y")
                    except Exception as e:
                        logging.error(f"Failed to update e_verify after email sent: {str(e)}")
                    
                    return func.HttpResponse(
                        json.dumps({
                            "notificationType": "email",
                            "status": "success"
                        }),
                        status_code=200,
                        mimetype="application/json"
                    )
                else:
                    logging.error(f"Email sending failed: {email_result['message']}")
                    return func.HttpResponse(
                        json.dumps({
                            "notificationType": "email",
                            "status": "error",
                            "message": email_result["message"]
                        }),
                        status_code=500,
                        mimetype="application/json"
                    )
            
            elif existing_record["e_verify"] == "Y" and existing_record["s_verify"] == "N":
                # Check if SMS verification is enabled
                if enable_sms_verification != "Y":
                    logging.info("SMS verification is disabled (ENABLE_SMS_VERIFICATION=N). Auto-completing verification.")
                    try:
                        update_session_record(session_id, {"s_verify": "Y"})
                        logging.info("s_verify updated to Y (SMS disabled, auto-verified)")
                    except Exception as e:
                        logging.error(f"Failed to update s_verify: {str(e)}")
                    
                    return func.HttpResponse(
                        json.dumps({
                            "notificationType": "email",
                            "status": "success",
                            "message": "Verification complete (SMS verification disabled)"
                        }),
                        status_code=200,
                        mimetype="application/json"
                    )
                
                # SMS is enabled, proceed with SMS sending
                logging.info("e_verify is Y and s_verify is N. Sending SMS OTP.")
                
                sms_result = send_sms(existing_record["mobile_no"], existing_record["sms_otp"])
                
                if sms_result["success"]:
                    logging.info("SMS sent successfully")
                    try:
                        update_session_record(session_id, {"s_verify": "Y"})
                        logging.info("s_verify updated to Y")
                    except Exception as e:
                        logging.error(f"Failed to update s_verify after SMS sent: {str(e)}")
                    
                    return func.HttpResponse(
                        json.dumps({
                            "notificationType": "sms",
                            "status": "success"
                        }),
                        status_code=200,
                        mimetype="application/json"
                    )
                else:
                    logging.error(f"SMS sending failed: {sms_result['message']}")
                    return func.HttpResponse(
                        json.dumps({
                            "notificationType": "sms",
                            "status": "error",
                            "message": sms_result["message"]
                        }),
                        status_code=500,
                        mimetype="application/json"
                    )
            
            else:
                logging.info("Both email and SMS already verified")
                return func.HttpResponse(
                    json.dumps({
                        "status": "error",
                        "message": "Both email and SMS OTPs already sent and verified"
                    }),
                    status_code=400,
                    mimetype="application/json"
                )
    
    except ValueError as e:
        logging.error(f"Invalid request body: {str(e)}")
        return func.HttpResponse(
            json.dumps({
                "status": "error",
                "message": "Invalid request body"
            }),
            status_code=400,
            mimetype="application/json"
        )
    
    except Exception as e:
        logging.error(f"Error processing request: {str(e)}")
        return func.HttpResponse(
            json.dumps({
                "status": "error",
                "message": f"Internal server error: {str(e)}"
            }),
            status_code=500,
            mimetype="application/json"
        )
