DROP TABLE IF EXISTS Room_Amenities, Dorm_Amenities, Amenities, Rooms, Dorms, Landlords CASCADE;

CREATE TABLE Landlords (
    Landlord_ID INT PRIMARY KEY,
    First_Name VARCHAR(50),
    Last_Name VARCHAR(50),
    Contact_Number VARCHAR(15),
    Email VARCHAR(100)
);

CREATE TABLE Dorms (
    Dorm_ID INT PRIMARY KEY,
    Dorm_Name VARCHAR(50),
    Address VARCHAR(100),
    Dorm_Capacity INT,
    Facebook_Page VARCHAR(100),
    Fare_to_Campus DECIMAL(10, 2),
    Landlord_ID INT UNIQUE NOT NULL REFERENCES Landlords(Landlord_ID)
);

CREATE TABLE Rooms (
    Room_ID INT PRIMARY KEY,
    Room_Number VARCHAR(10),
    Room_Type VARCHAR(20),
    Room_Capacity INT,
    Room_Rate DECIMAL(10, 2),
    Dorm_ID INT NOT NULL REFERENCES Dorms(Dorm_ID)
);

CREATE TABLE Amenities (
    Amenity_ID INT PRIMARY KEY,
    Amenity_Name VARCHAR(50) UNIQUE NOT NULL,
    Description VARCHAR(255)
);

CREATE TABLE Dorm_Amenities (
    Dorm_ID INT REFERENCES Dorms(Dorm_ID) ON DELETE CASCADE,
    Amenity_ID INT REFERENCES Amenities(Amenity_ID) ON DELETE CASCADE,
    PRIMARY KEY (Dorm_ID, Amenity_ID)
);

CREATE TABLE Room_Amenities (
    Room_ID INT REFERENCES Rooms(Room_ID) ON DELETE CASCADE,
    Amenity_ID INT REFERENCES Amenities(Amenity_ID) ON DELETE CASCADE,
    PRIMARY KEY (Room_ID, Amenity_ID)
);

CREATE TABLE IF NOT EXISTS users (
    user_id SERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE dorms
ADD COLUMN IF NOT EXISTS user_id INT REFERENCES users(user_id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS dorm_images (
    image_id SERIAL PRIMARY KEY,
    dorm_id INT NOT NULL REFERENCES dorms(dorm_id) ON DELETE CASCADE,
    image_path VARCHAR(255) NOT NULL,
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);